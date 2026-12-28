//! PIN Context Management
//!
//! Personal IoT Network Manager context (TS 23.542)
//! PEGC (PIN Element Gateway Controller) functionality

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

pub mod continuity;
pub mod handover;
pub mod registration;
pub mod services;

/// PIN Element type (TS 23.542 5.2)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PinElementType {
    /// PIN Element with Gateway capability (PEGC)
    Gateway,
    /// PIN Element (sensor, actuator, etc.)
    #[default]
    Element,
    /// PIN Management Entity
    ManagementEntity,
}

/// PIN Element role (TS 23.542 §5.2)
///
/// Mapping from `PinElementType`:
///   - `Gateway`          → `Pegc`   (carries relay/routing capability)
///   - `ManagementEntity` → `Pemc`   (carries management capability)
///   - `Element`          → `Regular` (plain sensor/actuator, no special privilege)
///
/// A separate enum is kept (rather than just using `PinElementType`) so that
/// future spec revisions can introduce new types without silently expanding
/// role semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinElementRole {
    /// PIN Element with Management Capability — may perform PIN management ops.
    Pemc,
    /// PIN Element with Gateway Capability — may have relay semantics.
    Pegc,
    /// Plain element — no elevated privilege.
    Regular,
}

impl PinElementRole {
    /// Derive the *requested* role from the element type. PIND-06: this is no
    /// longer the *granted* role — a requested PEMC/PEGC role is granted only
    /// after an authorization/subscription check in [`PinContext::element_register`];
    /// an unauthorized caller is downgraded to `Regular`.
    pub fn from_type(element_type: PinElementType) -> Self {
        match element_type {
            PinElementType::ManagementEntity => PinElementRole::Pemc,
            PinElementType::Gateway => PinElementRole::Pegc,
            PinElementType::Element => PinElementRole::Regular,
        }
    }
}

/// PEMC cardinality rank within a PIN (TS 23.542 §6.5.2): exactly one primary
/// PEMC, all others secondary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PemcRank {
    /// The single primary PEMC of the PIN.
    Primary,
    /// A secondary PEMC, eligible for take-over (§8.5.10).
    Secondary,
}

/// PEGC cardinality rank within a PIN (TS 23.542 §6.5.3): exactly one default
/// PEGC, all others backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PegcRank {
    /// The single default PEGC of the PIN.
    Default,
    /// A backup PEGC, eligible for take-over (§8.5.10).
    Backup,
}

/// PIN Element status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PinElementStatus {
    #[default]
    Registered,
    Active,
    Inactive,
    Deregistered,
}

/// PIN Element registration
#[derive(Debug, Clone)]
pub struct PinElement {
    /// Unique PIN Element ID (bespoke `pe-N` resource handle).
    pub element_id: String,
    /// PIN client ID (TS 23.542 §7.2.4) — newly assigned at registration and
    /// returned to the PINE (mandatory response IE, Table 8.4.2.3.3-1). PIND-06.
    pub pin_client_id: String,
    /// Element type
    pub element_type: PinElementType,
    /// *Granted* element role (after the PIND-06 authorization gate).
    pub role: PinElementRole,
    /// Element status
    pub status: PinElementStatus,
    /// PIN ID this element belongs to
    pub pin_id: String,
    /// Element capabilities
    pub capabilities: Vec<String>,
    /// SUPI of the UE hosting this PIN element (if UE-based)
    pub host_supi: Option<String>,
    /// Gateway element ID serving this element (the PIN default PEGC at
    /// registration time, for non-gateway elements).
    pub gateway_id: Option<String>,
    /// The gateway that a PEMC gave this element (#3137): it goes before the default one
    /// while it is an available gateway of the PIN.
    pub given_gateway: Option<String>,
    /// Relay path (element IDs forming the relay chain)
    pub relay_path: Vec<String>,
    /// PINE Address — IP address of the PINE (mandatory register IE,
    /// TS 23.542 Table 8.4.2.3.2-1). PIND-05.
    pub pine_address: Option<String>,
    /// Port used by the PINE to expose a service (mandatory register IE). PIND-05.
    pub port: Option<u16>,
    /// MAC address (optional register IE). PIND-05.
    pub mac_address: Option<String>,
    /// Vendor name (optional register IE). PIND-05.
    pub vendor_name: Option<String>,
    /// Device description (optional register IE). PIND-05.
    pub device_description: Option<String>,
    /// PEMC cardinality rank (Primary/Secondary), set only for granted PEMCs.
    /// PIND-07.
    pub pemc_rank: Option<PemcRank>,
    /// PEGC cardinality rank (Default/Backup), set only for granted PEGCs.
    /// PIND-07.
    pub pegc_rank: Option<PegcRank>,
    /// Per-element heartbeat timer (seconds) — the maximum gap allowed between
    /// keep-alives before a PEMC counts as not available. PIND-09.
    pub heartbeat_timer: u64,
    /// Last keep-alive timestamp (epoch seconds). PIND-09.
    pub last_heartbeat: u64,
    /// Since when (epoch seconds) the element is not available (#3135): a PEMC
    /// that missed its heartbeat, or any element that a PEMC reported.
    pub unavailable_since: Option<u64>,
    /// Where a PEMC takes notifications about its PIN (#3136).
    pub notification_uri: Option<String>,
    /// The services that a PEMC told of (#3731).
    pub services: Vec<services::ElementService>,
}

impl PinElement {
    pub fn is_available(&self) -> bool {
        self.unavailable_since.is_none()
    }
}

/// Default PIN lifetime (24h) used when no CLI/config override is supplied.
pub const DEFAULT_PIN_LIFETIME_SECS: u64 = 86_400;
/// Default per-PIN heartbeat timer (seconds) used when no override is supplied.
pub const DEFAULT_HEARTBEAT_SECS: u64 = 30;
/// Default number of PINs one owner may have (#3139).
pub const DEFAULT_MAX_PINS_PER_OWNER: usize = 16;
/// Default number of elements one PIN may have (#3138).
pub const DEFAULT_MAX_ELEMENTS_PER_PIN: usize = 256;

/// Current wall-clock time in seconds since the Unix epoch.
///
/// Falls back to `0` on the (practically impossible) pre-epoch clock so this
/// never panics on a request-serving path.
pub fn now_epoch_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// #1873: the first ID sequence number of this process: the boot time in
/// microseconds since the epoch. IDs used to restart at 1, so after a restart a
/// stale PINE still holding `pe-2` heartbeated, or relayed through, whichever
/// element the new process numbered 2 (TS 23.542 §8.8: the PIN server
/// identifies an element by the identifier it assigned).
///
/// #1953 (R32 on #1950): the seed is random, not the wall clock. A clock
/// stepped backwards could re-issue the previous process's IDs, and a
/// clock-derived ID tells a prober roughly what IDs exist. 40 random bits:
/// two process lifetimes overlap only if one's run of IDs reaches the other's,
/// with odds about (n + m) / 2^40 per restart, and the sequence still
/// increases within a process (PIND-07 "lowest id").
fn boot_id_base() -> usize {
    let r = uuid::Uuid::new_v4();
    let b = r.as_bytes();
    let v = b[..5].iter().fold(0u64, |acc, &x| acc << 8 | u64::from(x));
    (v as usize).max(1)
}

/// Extract the numeric sequence from a `prefix-N` id for "lowest-id" ordering
/// (PIND-07 take-over picks the lowest-id backup). A non-numeric / malformed id
/// sorts last (`u64::MAX`) so it never silently wins a take-over.
fn id_seq(id: &str) -> u64 {
    id.rsplit('-')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(u64::MAX)
}

/// PINE registration input (TS 23.542 Table 8.4.2.3.2-1). Mandatory presence of
/// PINE Address / Port / UE Identifier / Security credentials is validated at
/// the HTTP handler; the context layer stores whatever it is given. PIND-05.
#[derive(Debug, Clone)]
pub struct PinElementRegistration {
    /// Requested element type (self-asserted; the granted role is gated). PIND-06.
    pub element_type: PinElementType,
    /// Advertised capabilities.
    pub capabilities: Vec<String>,
    /// Hosting UE SUPI, if any.
    pub host_supi: Option<String>,
    /// PINE Address (mandatory IE). PIND-05.
    pub pine_address: String,
    /// Port (mandatory IE). PIND-05.
    pub port: u16,
    /// MAC address (optional IE). PIND-05.
    pub mac_address: Option<String>,
    /// Vendor name (optional IE). PIND-05.
    pub vendor_name: Option<String>,
    /// Device description (optional IE). PIND-05.
    pub device_description: Option<String>,
    /// Where a PEMC takes notifications about its PIN (#3136).
    pub notification_uri: Option<String>,
}

impl PinElementRegistration {
    /// Construct with the mandatory PINE Address + Port and a requested type.
    pub fn new(element_type: PinElementType, pine_address: impl Into<String>, port: u16) -> Self {
        Self {
            element_type,
            capabilities: Vec::new(),
            host_supi: None,
            pine_address: pine_address.into(),
            port,
            mac_address: None,
            vendor_name: None,
            device_description: None,
            notification_uri: None,
        }
    }

    /// Builder: set advertised capabilities.
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Builder: set the hosting UE SUPI.
    pub fn with_host_supi(mut self, host_supi: Option<String>) -> Self {
        self.host_supi = host_supi;
        self
    }
}

/// What the server did to a PIN on its own account (TS 23.542 §8.5.3.2.3, §8.5.13.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinEvent {
    Deleted,
    /// Its time is over, but it is valid until `validity_end` (epoch seconds) and
    /// can be activated again.
    Deactivated {
        validity_end: u64,
    },
    /// Another element is the PEMC or the PEGC now, on request (§8.5.10).
    RoleChanged {
        role: PinElementRole,
        element_id: String,
        address: Option<String>,
        port: Option<u16>,
    },
}

/// A notification to the PEMCs of a PIN, or to all its members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinNotice {
    pub pin_id: String,
    pub uris: Vec<String>,
    pub event: PinEvent,
}

/// What a single liveness pass changed (PIND-09).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapStats {
    /// PEMCs that missed their heartbeat and are not available now.
    pub unavailable_pemcs: usize,
    /// Elements removed after a long time without being available.
    pub removed_elements: usize,
    /// PINs set inactive at their expiration time.
    pub deactivated_pins: usize,
    /// PINs deleted at their expiration time.
    pub deleted_pins: usize,
    /// Whom to tell.
    pub notices: Vec<PinNotice>,
}

/// The part of a PIN profile that a client may set. In a change, `None` leaves a
/// member as it is, and `Some(None)` removes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinProfileChange {
    pub name: Option<String>,
    pub notification_uri: Option<Option<String>>,
    /// UEs that may add their own elements, besides the owner and the PEMCs.
    pub allowed_ue_ids: Option<Vec<String>>,
    /// How long from now the PIN stays valid, in seconds.
    pub validity_duration: Option<Option<u64>>,
}

/// A change of a PIN (TS 23.542 §8.5.10, §8.5.13).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinChange {
    pub profile: PinProfileChange,
    /// Activate or deactivate the PIN.
    pub active: Option<bool>,
    /// The proposed expiration time (epoch seconds). The server grants at most its
    /// own lifetime from now.
    pub expiration_time: Option<u64>,
}

/// Personal IoT Network
#[derive(Debug, Clone)]
pub struct PersonalIotNetwork {
    /// Unique PIN ID
    pub pin_id: String,
    /// PIN name
    pub name: String,
    /// Owner SUPI
    pub owner_supi: String,
    /// Primary PEMC element ID (TS 23.542 §6.5.2 — exactly one). PIND-07.
    pub primary_pemc_id: Option<String>,
    /// Default PEGC element ID (TS 23.542 §6.5.3 — exactly one). Replaces the
    /// former single `gateway_id`. PIND-07.
    pub default_pegc_id: Option<String>,
    /// Member element IDs
    pub member_ids: Vec<String>,
    /// PIN status
    pub active: bool,
    /// Expiration time (epoch seconds). Mandatory PIN-create response IE per
    /// TS 23.542 §8.5.2.3.3 Table 8.5.2.3.3-1. Consumed by the PIND-09 reaper.
    pub expiration_time: u64,
    /// Heartbeat timer (seconds). Mandatory PIN-create response IE per
    /// TS 23.542 §8.5.2.3.3 Table 8.5.2.3.3-1. Seeds each element's heartbeat.
    pub heartbeat_timer: u64,
    /// Where the client that created the PIN takes notifications (#3136).
    pub notification_uri: Option<String>,
    /// UEs that may add their own elements, besides the owner and the PEMCs (#3138).
    pub allowed_ue_ids: Vec<String>,
    /// Until when (epoch seconds) an expired PIN is kept inactive (§8.5.13.1).
    pub validity_end: Option<u64>,
}

impl PersonalIotNetwork {
    fn apply_profile(&mut self, change: PinProfileChange, now: u64) {
        if let Some(name) = change.name {
            self.name = name;
        }
        if let Some(uri) = change.notification_uri {
            self.notification_uri = uri;
        }
        if let Some(allowed) = change.allowed_ue_ids {
            self.allowed_ue_ids = allowed;
        }
        if let Some(duration) = change.validity_duration {
            self.validity_end = duration.map(|d| now.saturating_add(d));
        }
    }
}

/// Error type for authorization-gated context operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinContextError {
    /// The caller is not the PIN owner and has no PEMC privilege.
    /// Cause: `PEMC_REQUIRES_OWNER`
    PemcRequiresOwner,
    /// The target element exists but is not a PEGC.
    /// Cause: `RELAY_ONLY_FOR_PEGC`
    RelayOnlyForPegc,
    /// PIN creation failed: no PEGC candidate is available among the owner's
    /// registered elements (TS 23.542 §8.5.2.2). Cause: `NO_PEGC_AVAILABLE`
    NoPegcAvailable,
    /// The maximum number of PINs has been reached. Cause: `MAX_PINS_REACHED`
    MaxPinsReached,
    /// The owner has as many PINs as one owner may have (#3139).
    MaxPinsPerOwnerReached,
    /// The PIN has as many elements as a PIN may have (#3138).
    MaxElementsReached,
    /// The element has as many services as one element may have (#3731).
    MaxServicesReached,
    /// The caller may not add an element to this PIN (TS 23.542 §6.3.5).
    ElementNotAllowed,
    /// The PIN is deactivated: no element joins it, and its services are not
    /// accessible (TS 23.542 §8.5.13.1).
    PinNotActive,
    /// The element does not have the role that another one is to take (#3368).
    NotInRole,
    /// No element can take the role, or the proposed one cannot.
    NoSuccessor,
    /// The element that was asked does not take the role.
    RoleRefused,
    /// Only a PEMC of the PIN may do this, for itself (#3137).
    PemcRequired,
    /// The element is not in this PIN.
    ElementNotFound,
    /// The element does not go through the source gateway.
    NotItsGateway,
    /// The target is no other gateway that serves the PIN now.
    NoTargetGateway,
    /// The requested resource (PIN or element) was not found.
    NotFound,
}

impl PinContextError {
    /// A machine-readable cause string for ProblemDetails.
    pub fn cause(&self) -> &'static str {
        match self {
            PinContextError::PemcRequiresOwner => "PEMC_REQUIRES_OWNER",
            PinContextError::RelayOnlyForPegc => "RELAY_ONLY_FOR_PEGC",
            PinContextError::NoPegcAvailable => "NO_PEGC_AVAILABLE",
            PinContextError::MaxPinsReached => "MAX_PINS_REACHED",
            PinContextError::MaxPinsPerOwnerReached => "MAX_PINS_PER_OWNER_REACHED",
            PinContextError::MaxElementsReached => "MAX_ELEMENTS_REACHED",
            PinContextError::MaxServicesReached => "MAX_SERVICES_REACHED",
            PinContextError::ElementNotAllowed => "ELEMENT_NOT_ALLOWED",
            PinContextError::PinNotActive => "PIN_NOT_ACTIVE",
            PinContextError::NotInRole => "NOT_IN_ROLE",
            PinContextError::NoSuccessor => "NO_SUCCESSOR",
            PinContextError::RoleRefused => "ROLE_REFUSED",
            PinContextError::PemcRequired => "PEMC_REQUIRED",
            PinContextError::ElementNotFound => "ELEMENT_NOT_FOUND",
            PinContextError::NotItsGateway => "NOT_ITS_GATEWAY",
            PinContextError::NoTargetGateway => "NO_TARGET",
            PinContextError::NotFound => "NOT_FOUND",
        }
    }

    /// A human-readable detail string.
    pub fn detail(&self) -> &'static str {
        match self {
            PinContextError::PemcRequiresOwner => {
                "The caller must be the PIN owner or an already-registered PEMC \
                 of this PIN (or, for a heartbeat or relay path, the element itself)"
            }
            PinContextError::RelayOnlyForPegc => {
                "A relay path may only be set on a PEGC (gateway) element"
            }
            PinContextError::NoPegcAvailable => {
                "PIN creation requires an available PEGC; no gateway-capable \
                 (or PEMC-as-PEGC) element is registered for the owner"
            }
            PinContextError::MaxPinsReached => "The maximum number of PINs has been reached",
            PinContextError::MaxPinsPerOwnerReached => {
                "The owner has the maximum number of PINs of one owner"
            }
            PinContextError::MaxElementsReached => "The PIN has the maximum number of elements",
            PinContextError::MaxServicesReached => "The element has the maximum number of services",
            PinContextError::ElementNotAllowed => {
                "Only the PIN owner, a PEMC of the PIN or a UE that the PIN profile \
                 allows may add an element"
            }
            PinContextError::PinNotActive => "The PIN is deactivated",
            PinContextError::NotInRole => "The predecessor does not have this role now",
            PinContextError::NoSuccessor => {
                "The proposed element is no available member of the PIN that can take the \
                 role, or no member can"
            }
            PinContextError::RoleRefused => "The element did not accept the role",
            PinContextError::PemcRequired => "The requester is no PEMC of the caller in this PIN",
            PinContextError::ElementNotFound => "The PIN has no such element",
            PinContextError::NotItsGateway => "The element goes through another PEGC",
            PinContextError::NoTargetGateway => "The target is no other available PEGC of this PIN",
            PinContextError::NotFound => "The requested resource was not found",
        }
    }
}

/// Authorization predicate shared by the management-gated operations
/// (PEMC registration, PIN delete, element deregister).
///
/// A caller is authorized for a PIN when it is either the PIN owner, or a
/// SUPI that hosts an already-registered PEMC (management) element of that
/// PIN. Mirrors TS 23.542 §8.5.3.2.1 / §8.5.8.2.3 (owner-or-PEMC).
fn caller_is_owner_or_pemc(
    pin: &PersonalIotNetwork,
    caller: &str,
    elements: &HashMap<String, PinElement>,
) -> bool {
    if !caller.is_empty() && caller == pin.owner_supi {
        return true;
    }
    if caller.is_empty() {
        return false;
    }
    pin.member_ids.iter().any(|id| {
        elements
            .get(id)
            .map(|e| e.role == PinElementRole::Pemc && e.host_supi.as_deref() == Some(caller))
            .unwrap_or(false)
    })
}

/// #1873: `caller` may act on `element_id` as the element itself (its hosting
/// UE's SUPI) or as the owner or a PEMC of its PIN. With `pin_id`, the element
/// must also belong to that PIN. `NotFound` for an unknown element, one outside
/// `pin_id`, or one whose PIN is gone; `PemcRequiresOwner` for anyone else,
/// including an anonymous caller.
fn authorize_element_caller(
    pins: &HashMap<String, PersonalIotNetwork>,
    elements: &HashMap<String, PinElement>,
    pin_id: Option<&str>,
    element_id: &str,
    caller: Option<&str>,
) -> Result<(), PinContextError> {
    let element = elements.get(element_id).ok_or(PinContextError::NotFound)?;
    if pin_id.is_some_and(|p| p != element.pin_id) {
        return Err(PinContextError::NotFound);
    }
    let pin = pins.get(&element.pin_id).ok_or(PinContextError::NotFound)?;
    let caller = caller.unwrap_or("");
    let is_self = !caller.is_empty() && element.host_supi.as_deref() == Some(caller);
    if is_self || caller_is_owner_or_pemc(pin, caller, elements) {
        Ok(())
    } else {
        log::debug!(
            "PIN element {element_id}: refused, not from the element nor from the owner or \
             a PEMC of PIN {}",
            element.pin_id
        );
        Err(PinContextError::PemcRequiresOwner)
    }
}

/// The available element with `role` that registered first, in the PINs that `in_pin` accepts.
fn first_available(
    elements: &HashMap<String, PinElement>,
    role: PinElementRole,
    in_pin: impl Fn(&str) -> bool,
) -> Option<String> {
    elements
        .values()
        .filter(|e| e.role == role && e.is_available() && in_pin(&e.pin_id))
        .map(|e| e.element_id.clone())
        .min_by_key(|id| id_seq(id))
}

/// Settle who is primary PEMC and default PEGC in the PINs of `owner` after an
/// element came, went, or became (un)available (PIND-07; TS 23.542 §6.5.2,
/// §6.5.3, §8.5.10). An available holder stays. One PEGC can serve several PINs
/// of its owner, so all of them are looked at (#3134). A holder that is not
/// available stays only while nobody can take over.
fn settle_roles(
    pins: &mut HashMap<String, PersonalIotNetwork>,
    elements: &mut HashMap<String, PinElement>,
    owner: &str,
) {
    let owned: Vec<String> = pins
        .values()
        .filter(|p| p.owner_supi == owner)
        .map(|p| p.pin_id.clone())
        .collect();
    for pin_id in &owned {
        let Some(pin) = pins.get(pin_id) else {
            continue;
        };
        let available = |id: &String| elements.get(id).is_some_and(PinElement::is_available);
        let known = |id: &String| elements.contains_key(id);
        let is_gateway = |id: &String| {
            elements
                .get(id)
                .is_some_and(|e| e.role == PinElementRole::Pegc)
        };
        let here = |p: &str| p == pin_id;

        let pemc = pin.primary_pemc_id.clone();
        let pemc = pemc
            .clone()
            .filter(available)
            .or_else(|| first_available(elements, PinElementRole::Pemc, here))
            .or(pemc.filter(known));
        let pegc = pin.default_pegc_id.clone();
        let pegc = pegc
            .clone()
            .filter(|id| available(id) && is_gateway(id))
            .or_else(|| first_available(elements, PinElementRole::Pegc, here))
            .or_else(|| {
                // Only a PIN that had one takes a gateway of another PIN.
                pegc.as_ref().filter(|id| !available(id))?;
                first_available(elements, PinElementRole::Pegc, |p| {
                    owned.iter().any(|o| o == p)
                })
            })
            .or(pegc.filter(known));

        let given: Vec<(String, String)> = pin
            .member_ids
            .iter()
            .filter_map(|id| Some((id.clone(), elements.get(id)?.given_gateway.clone()?)))
            .filter(|(_, gateway)| continuity::serves(pin, elements, gateway))
            .collect();

        let Some(pin) = pins.get_mut(pin_id) else {
            continue;
        };
        for (what, held, next) in [
            ("primary PEMC", &mut pin.primary_pemc_id, &pemc),
            ("default PEGC", &mut pin.default_pegc_id, &pegc),
        ] {
            if held != next {
                log::info!("PIN {pin_id}: the {what} is {next:?} (was {held:?})");
                held.clone_from(next);
            }
        }
        for id in &pin.member_ids {
            let Some(element) = elements.get_mut(id) else {
                continue;
            };
            match element.role {
                PinElementRole::Pemc => {
                    element.pemc_rank = Some(if pemc.as_ref() == Some(id) {
                        PemcRank::Primary
                    } else {
                        PemcRank::Secondary
                    });
                }
                PinElementRole::Pegc => {
                    element.pegc_rank = Some(if pegc.as_ref() == Some(id) {
                        PegcRank::Default
                    } else {
                        PegcRank::Backup
                    });
                }
                PinElementRole::Regular => {}
            }
            let own = given.iter().find(|(of, _)| of == id);
            element.given_gateway = own.map(|(_, gateway)| gateway.clone());
            element.gateway_id = element.given_gateway.clone().or_else(|| pegc.clone());
        }
    }
}

/// Remove a PIN, its elements and its entry in the owner index, and settle the
/// roles in the owner's other PINs.
fn remove_pin_locked(
    pins: &mut HashMap<String, PersonalIotNetwork>,
    owners: &mut HashMap<String, Vec<String>>,
    elements: &mut HashMap<String, PinElement>,
    pin_id: &str,
) -> Option<PersonalIotNetwork> {
    let pin = pins.remove(pin_id)?;
    if let Some(owned) = owners.get_mut(&pin.owner_supi) {
        owned.retain(|id| id != pin_id);
        if owned.is_empty() {
            owners.remove(&pin.owner_supi);
        }
    }
    for id in &pin.member_ids {
        elements.remove(id);
    }
    settle_roles(pins, elements, &pin.owner_supi);
    Some(pin)
}

/// The addresses to notify about `pin`: of its creator and of its PEMCs.
fn notification_uris(
    pin: &PersonalIotNetwork,
    elements: &HashMap<String, PinElement>,
) -> Vec<String> {
    let mut uris: Vec<String> = pin.notification_uri.iter().cloned().collect();
    for uri in pin
        .member_ids
        .iter()
        .filter_map(|id| elements.get(id))
        .filter(|e| e.role == PinElementRole::Pemc)
        .filter_map(|e| e.notification_uri.as_ref())
    {
        if !uris.contains(uri) {
            uris.push(uri.clone());
        }
    }
    uris
}

/// PIN Context
///
/// **PIND-11 — persistence DEFERRED + FLAGGED.** All PIN profiles and element
/// registrations are held in-memory only (the `RwLock<HashMap<..>>` fields
/// below) and are lost on restart; `fini` clears everything. pind has **no**
/// `mongodb` / `nextgcore-dbi` dependency in its own `Cargo.toml` today, and the
/// remediation rule for this batch forbids touching any `libs/` crate. A
/// write-through persistence backend (TS 23.542 §6.5.4 PIN-profile storage)
/// therefore cannot be added without either a new direct `mongodb` dependency
/// on this binary or a shared-lib change, so it is intentionally left
/// unimplemented here. The data model (`PersonalIotNetwork` / `PinElement`) is
/// already plain, owned, `Clone`-able state that serializes cleanly, so a
/// future PIND-11 pass can add a backend additively without reshaping it.
pub struct PinContext {
    /// PIN networks
    pin_networks: RwLock<HashMap<String, PersonalIotNetwork>>,
    /// PIN Elements (element_id -> element)
    elements: RwLock<HashMap<String, PinElement>>,
    /// SUPI -> list of owned PIN IDs
    owner_index: RwLock<HashMap<String, Vec<String>>>,
    /// Next ID generator
    next_id: AtomicUsize,
    /// Maximum PINs
    max_pins: usize,
    /// Maximum PINs of one owner (#3139).
    max_pins_per_owner: usize,
    /// Maximum elements of one PIN (#3138).
    max_elements_per_pin: usize,
    /// How long an element may be unavailable before it is removed (seconds); 0
    /// keeps it (#3135).
    element_removal_secs: u64,
    /// Default PIN lifetime (seconds) applied at create (PIND-03).
    default_pin_lifetime_secs: u64,
    /// Default per-PIN heartbeat timer (seconds) applied at create (PIND-03).
    default_heartbeat_secs: u64,
    /// PIND-08: when true, PIN creation fails with `NoPegcAvailable` unless a
    /// PEGC candidate (gateway-capable, or PEMC-as-PEGC fallback) is available
    /// among the owner's registered elements. Default false so a fresh owner
    /// can bootstrap their first PIN.
    require_pegc_at_create: bool,
    /// Context initialized flag
    initialized: AtomicBool,
}

impl PinContext {
    pub fn new() -> Self {
        Self {
            pin_networks: RwLock::new(HashMap::new()),
            elements: RwLock::new(HashMap::new()),
            owner_index: RwLock::new(HashMap::new()),
            next_id: AtomicUsize::new(boot_id_base()),
            max_pins: 0,
            max_pins_per_owner: DEFAULT_MAX_PINS_PER_OWNER,
            max_elements_per_pin: DEFAULT_MAX_ELEMENTS_PER_PIN,
            element_removal_secs: 0,
            default_pin_lifetime_secs: DEFAULT_PIN_LIFETIME_SECS,
            default_heartbeat_secs: DEFAULT_HEARTBEAT_SECS,
            require_pegc_at_create: false,
            initialized: AtomicBool::new(false),
        }
    }

    pub fn init(&mut self, max_pins: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_pins = max_pins;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("PIN context initialized with max {max_pins} PINs");
    }

    /// Configure the lifecycle defaults assigned to a PIN at create time
    /// (PIND-03). Threaded from the `--default-pin-lifetime-secs` /
    /// `--default-heartbeat-secs` CLI flags.
    pub fn set_lifecycle_defaults(&mut self, lifetime_secs: u64, heartbeat_secs: u64) {
        self.default_pin_lifetime_secs = lifetime_secs;
        self.default_heartbeat_secs = heartbeat_secs;
    }

    /// Limits of one owner and of one PIN, and the time after which an element that
    /// is not available is removed (0: never).
    pub fn set_limits(
        &mut self,
        max_pins_per_owner: usize,
        max_elements_per_pin: usize,
        element_removal_secs: u64,
    ) {
        self.max_pins_per_owner = max_pins_per_owner;
        self.max_elements_per_pin = max_elements_per_pin;
        self.element_removal_secs = element_removal_secs;
    }

    /// PIND-08: require an available PEGC at PIN create (otherwise creation
    /// fails with `NoPegcAvailable`).
    pub fn set_require_pegc_at_create(&mut self, require: bool) {
        self.require_pegc_at_create = require;
    }

    /// Default PIN lifetime (seconds) assigned at create.
    pub fn default_pin_lifetime_secs(&self) -> u64 {
        self.default_pin_lifetime_secs
    }

    /// Default per-PIN heartbeat timer (seconds) assigned at create.
    pub fn default_heartbeat_secs(&self) -> u64 {
        self.default_heartbeat_secs
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut pins) = self.pin_networks.write() {
            pins.clear();
        }
        if let Ok(mut elements) = self.elements.write() {
            elements.clear();
        }
        if let Ok(mut owners) = self.owner_index.write() {
            owners.clear();
        }
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("PIN context finalized");
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// `prefix-<random>-<seq>`. #1953 (R32 on #1967 M1): the 64 random bits
    /// make every ID unguessable on its own, so creating one PIN no longer
    /// reveals its neighbours' IDs. The trailing sequence number keeps PIND-07's
    /// "lowest id = registered first" (`id_seq` reads the last segment).
    fn alloc_id(&self, prefix: &str) -> String {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let r = uuid::Uuid::new_v4();
        let b = r.as_bytes();
        let random = b[..8].iter().fold(String::new(), |mut acc, x| {
            use std::fmt::Write;
            let _ = write!(acc, "{x:02x}");
            acc
        });
        format!("{prefix}-{random}-{id}")
    }

    /// #1953 (R32 on #1967): whether `caller` may read PIN `pin_id` (its owner
    /// and membership), list it, or discover its elements: the owner or a PEMC
    /// of the PIN (TS 23.542 §8.5: PIN management is the owner's and the
    /// PEMC's). `NotFound` for an
    /// unknown PIN, `PemcRequiresOwner` for anyone else, anonymous included.
    pub fn authorize_pin_reader(
        &self,
        pin_id: &str,
        caller: Option<&str>,
    ) -> Result<(), PinContextError> {
        let pins = self
            .pin_networks
            .read()
            .map_err(|_| PinContextError::NotFound)?;
        let elements = self
            .elements
            .read()
            .map_err(|_| PinContextError::NotFound)?;
        let pin = pins.get(pin_id).ok_or(PinContextError::NotFound)?;
        let caller = caller.unwrap_or("");
        // R32 on #1967: hosting an element is NOT read membership. Anyone who
        // learns a pinId can self-register a Regular element (201), so that
        // would let a stranger read the PIN. Only the owner and PEMCs read it,
        // and a PEMC role is granted only with owner/PEMC approval (PIND-06).
        // An element still reads its own record (element GET).
        if caller_is_owner_or_pemc(pin, caller, &elements) {
            Ok(())
        } else {
            Err(PinContextError::PemcRequiresOwner)
        }
    }

    /// Select a PEGC candidate among the owner's registered elements
    /// (TS 23.542 §8.5.2.2). Prefers a gateway-capable element (PEGC), falling
    /// back to a PEMC ("PEMC may itself be PEGC"). Returns the lowest-id match.
    /// PIND-08.
    fn select_pegc_candidate(
        &self,
        owner_supi: &str,
        pins: &HashMap<String, PersonalIotNetwork>,
        elements: &HashMap<String, PinElement>,
    ) -> Option<String> {
        let owner_owns = |pin_id: &str| {
            pins.get(pin_id)
                .map(|p| p.owner_supi == owner_supi)
                .unwrap_or(false)
        };
        first_available(elements, PinElementRole::Pegc, owner_owns)
            // Fallback: a PEMC may itself act as PEGC.
            .or_else(|| first_available(elements, PinElementRole::Pemc, owner_owns))
    }

    /// Create a new Personal IoT Network.
    ///
    /// PIND-08: at create, a PEGC candidate is selected among the owner's
    /// registered elements and recorded as the PIN's default PEGC. When
    /// `require_pegc_at_create` is set and no candidate qualifies, creation
    /// fails with `NoPegcAvailable`.
    pub fn pin_create(
        &self,
        owner_supi: &str,
        profile: PinProfileChange,
    ) -> Result<PersonalIotNetwork, PinContextError> {
        let mut pins = self
            .pin_networks
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let mut owners = self
            .owner_index
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let elements = self
            .elements
            .read()
            .map_err(|_| PinContextError::NotFound)?;

        if pins.len() >= self.max_pins {
            log::error!("Maximum PINs [{}] reached", self.max_pins);
            return Err(PinContextError::MaxPinsReached);
        }
        if owners.get(owner_supi).map_or(0, Vec::len) >= self.max_pins_per_owner {
            log::warn!(
                "PIN create denied: the owner has {} PINs, the most of one owner",
                self.max_pins_per_owner
            );
            return Err(PinContextError::MaxPinsPerOwnerReached);
        }

        // PIND-08: PEGC candidate selection over the owner's existing elements.
        let default_pegc_id = self.select_pegc_candidate(owner_supi, &pins, &elements);
        if self.require_pegc_at_create && default_pegc_id.is_none() {
            log::warn!("PIN create denied: no PEGC available");
            return Err(PinContextError::NoPegcAvailable);
        }

        let pin_id = self.alloc_id("pin");
        let now = now_epoch_secs();
        let mut pin = PersonalIotNetwork {
            pin_id: pin_id.clone(),
            name: "Unnamed PIN".to_string(),
            owner_supi: owner_supi.to_string(),
            primary_pemc_id: None,
            default_pegc_id,
            member_ids: Vec::new(),
            active: true,
            // PIND-03: mandatory Expiration time + Heartbeat Timer assigned at
            // create from the configured lifecycle defaults.
            expiration_time: now.saturating_add(self.default_pin_lifetime_secs),
            heartbeat_timer: self.default_heartbeat_secs,
            notification_uri: None,
            allowed_ue_ids: Vec::new(),
            validity_end: None,
        };
        pin.apply_profile(profile, now);

        owners
            .entry(owner_supi.to_string())
            .or_default()
            .push(pin_id.clone());
        pins.insert(pin_id, pin.clone());

        log::info!(
            "PIN created: {} (default_pegc={:?})",
            pin.pin_id,
            pin.default_pegc_id
        );
        Ok(pin)
    }

    /// Change a PIN: its profile, its expiration time and whether it is active
    /// (#3136; TS 23.542 §8.5.10, §8.5.13). Only for its owner and its PEMCs.
    pub fn pin_update(
        &self,
        pin_id: &str,
        change: PinChange,
        caller_supi: Option<&str>,
    ) -> Result<PersonalIotNetwork, PinContextError> {
        self.pin_update_at(pin_id, change, caller_supi, now_epoch_secs())
    }

    fn pin_update_at(
        &self,
        pin_id: &str,
        change: PinChange,
        caller_supi: Option<&str>,
        now: u64,
    ) -> Result<PersonalIotNetwork, PinContextError> {
        let mut pins = self
            .pin_networks
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let elements = self
            .elements
            .read()
            .map_err(|_| PinContextError::NotFound)?;
        let pin = pins.get_mut(pin_id).ok_or(PinContextError::NotFound)?;
        if !caller_is_owner_or_pemc(pin, caller_supi.unwrap_or(""), &elements) {
            log::warn!("PIN {pin_id}: change denied, not from its owner or a PEMC");
            return Err(PinContextError::PemcRequiresOwner);
        }
        pin.apply_profile(change.profile, now);
        let latest = now.saturating_add(self.default_pin_lifetime_secs);
        if let Some(proposed) = change.expiration_time {
            pin.expiration_time = proposed.min(latest);
        }
        if let Some(active) = change.active {
            if active && now > pin.expiration_time {
                pin.expiration_time = latest;
            }
            if pin.active != active {
                log::info!("PIN {pin_id}: active={active}");
            }
            pin.active = active;
        }
        Ok(pin.clone())
    }

    /// Delete a PIN (PIND-04: authorized — caller must be the PIN owner or a
    /// registered PEMC of that PIN, per TS 23.542 §8.5.3.2.1).
    ///
    /// Returns:
    ///   - `Ok(pin)` on authorized delete (cascade-removes member elements).
    ///   - `Err(PinContextError::NotFound)` when `pin_id` does not exist.
    ///   - `Err(PinContextError::PemcRequiresOwner)` on authorization failure.
    pub fn pin_delete(
        &self,
        pin_id: &str,
        caller_supi: Option<&str>,
    ) -> Result<PersonalIotNetwork, PinContextError> {
        let mut pins = self
            .pin_networks
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let mut owners = self
            .owner_index
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let mut elements = self
            .elements
            .write()
            .map_err(|_| PinContextError::NotFound)?;

        // Authorize against the current state (immutable borrow), then mutate.
        {
            let pin = pins.get(pin_id).ok_or(PinContextError::NotFound)?;
            if !caller_is_owner_or_pemc(pin, caller_supi.unwrap_or(""), &elements) {
                log::warn!("PIN {pin_id}: delete denied, not from its owner or a PEMC");
                return Err(PinContextError::PemcRequiresOwner);
            }
        }

        let pin = remove_pin_locked(&mut pins, &mut owners, &mut elements, pin_id)
            .ok_or(PinContextError::NotFound)?;
        log::info!("PIN deleted: {pin_id}");
        Ok(pin)
    }

    /// Whether `caller` is the owner or a PEMC of a PIN.
    pub fn manages_a_pin(&self, caller: &str) -> bool {
        let (Ok(pins), Ok(elements)) = (self.pin_networks.read(), self.elements.read()) else {
            return false;
        };
        pins.values()
            .any(|pin| caller_is_owner_or_pemc(pin, caller, &elements))
    }

    /// Get a PIN by ID
    pub fn pin_find(&self, pin_id: &str) -> Option<PersonalIotNetwork> {
        self.pin_networks.read().ok()?.get(pin_id).cloned()
    }

    /// List PINs owned by a SUPI.
    ///
    /// PIND-00: never panics on a request-serving path — an absent owner
    /// yields an empty `Vec`, and a poisoned lock is logged and treated as
    /// empty rather than unwinding the handler.
    pub fn pins_by_owner(&self, supi: &str) -> Vec<PersonalIotNetwork> {
        // Acquire pins before owners to match the canonical lock order
        // (pins → owners → elements) used by the mutating paths, avoiding a
        // lock-order inversion with `pin_create`/`pin_delete`.
        let pins = match self.pin_networks.read() {
            Ok(g) => g,
            Err(_) => {
                log::error!("pins_by_owner: pin_networks lock poisoned; returning empty");
                return Vec::new();
            }
        };
        let owners = match self.owner_index.read() {
            Ok(g) => g,
            Err(_) => {
                log::error!("pins_by_owner: owner_index lock poisoned; returning empty");
                return Vec::new();
            }
        };

        owners
            .get(supi)
            .map(|ids| ids.iter().filter_map(|id| pins.get(id).cloned()).collect())
            .unwrap_or_default()
    }

    /// List all PINs.
    ///
    /// PIND-00: a poisoned lock returns an empty `Vec` instead of panicking.
    pub fn pin_list(&self) -> Vec<PersonalIotNetwork> {
        self.pin_networks
            .read()
            .map(|p| p.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn pin_count(&self) -> usize {
        self.pin_networks.read().map(|p| p.len()).unwrap_or(0)
    }

    /// Register a PIN Element (TS 23.542 §8.4.2).
    ///
    /// PIND-05: stores the mandatory PINE Address + Port and optional metadata.
    /// PIND-06: assigns a PIN client ID and gates the requested PEMC/PEGC role
    /// behind an authorization check — an unauthorized caller is *downgraded*
    /// to `Regular` rather than rejected (the registration still succeeds and
    /// returns a PIN client ID, per Table 8.4.2.3.3-1).
    /// PIND-07: assigns Primary/Secondary (PEMC) and Default/Backup (PEGC)
    /// cardinality ranks.
    /// PIND-09: seeds the per-element heartbeat timer and last-seen timestamp.
    ///
    /// #3138: the caller is the owner, a PEMC, or a UE that the PIN profile
    /// allows. `None` is an anonymous one, which the handler admits only in the
    /// `dev` profile.
    ///
    /// Returns `Err(PinContextError::NotFound)` when `pin_id` does not exist.
    pub fn element_register(
        &self,
        pin_id: &str,
        reg: PinElementRegistration,
        caller_supi: Option<&str>,
    ) -> Result<PinElement, PinContextError> {
        let mut pins = self
            .pin_networks
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let mut elements = self
            .elements
            .write()
            .map_err(|_| PinContextError::NotFound)?;

        let pin = pins.get_mut(pin_id).ok_or(PinContextError::NotFound)?;

        // PIND-06: gate the requested PEMC/PEGC role behind authorization.
        // Only the PIN owner or an existing PEMC may be granted an elevated
        // role; everyone else is downgraded to Regular.
        let authorized = caller_is_owner_or_pemc(pin, caller_supi.unwrap_or(""), &elements);
        if let Some(caller) = caller_supi.filter(|_| !authorized) {
            if !pin.allowed_ue_ids.iter().any(|allowed| allowed == caller) {
                log::warn!("PIN {pin_id}: element denied, its UE is not allowed");
                return Err(PinContextError::ElementNotAllowed);
            }
        }
        if !pin.active {
            return Err(PinContextError::PinNotActive);
        }
        if pin.member_ids.len() >= self.max_elements_per_pin {
            log::warn!(
                "PIN {pin_id}: element denied, the PIN has {} of them",
                pin.member_ids.len()
            );
            return Err(PinContextError::MaxElementsReached);
        }
        let granted_role = match reg.element_type {
            PinElementType::ManagementEntity if authorized => PinElementRole::Pemc,
            PinElementType::Gateway if authorized => PinElementRole::Pegc,
            PinElementType::ManagementEntity | PinElementType::Gateway => {
                log::info!(
                    "PINE role downgraded to Regular: not authorized for {:?} on PIN {pin_id}",
                    reg.element_type
                );
                PinElementRole::Regular
            }
            PinElementType::Element => PinElementRole::Regular,
        };

        let element_id = self.alloc_id("pe");
        let pin_client_id = self.alloc_id("pinc");

        let now = now_epoch_secs();
        let element = PinElement {
            element_id: element_id.clone(),
            pin_client_id,
            element_type: reg.element_type,
            role: granted_role,
            status: PinElementStatus::Registered,
            pin_id: pin_id.to_string(),
            capabilities: reg.capabilities,
            host_supi: reg.host_supi,
            // PIND-07: the ranks and the gateway are settled below.
            gateway_id: None,
            given_gateway: None,
            relay_path: Vec::new(),
            pine_address: Some(reg.pine_address),
            port: Some(reg.port),
            mac_address: reg.mac_address,
            vendor_name: reg.vendor_name,
            device_description: reg.device_description,
            pemc_rank: None,
            pegc_rank: None,
            heartbeat_timer: pin.heartbeat_timer,
            last_heartbeat: now,
            unavailable_since: None,
            notification_uri: reg.notification_uri,
            services: Vec::new(),
        };

        pin.member_ids.push(element_id.clone());
        let owner = pin.owner_supi.clone();
        elements.insert(element_id.clone(), element);
        settle_roles(&mut pins, &mut elements, &owner);
        let element = elements
            .get(&element_id)
            .cloned()
            .ok_or(PinContextError::NotFound)?;

        log::info!(
            "PIN Element registered: {} (type={:?}, role={:?}, pemc_rank={:?}, pegc_rank={:?}, pin={})",
            element.element_id,
            element.element_type,
            granted_role,
            element.pemc_rank,
            element.pegc_rank,
            pin_id
        );
        Ok(element)
    }

    /// Deregister a PIN Element (PIND-04: authorized — caller must be the
    /// owner or a registered PEMC of the element's PIN, per TS 23.542
    /// §8.5.8.2.3).
    ///
    /// PIND-07: if the removed element was the primary PEMC or default PEGC,
    /// the lowest-id secondary/backup is promoted (role take-over, §8.5.10).
    ///
    /// Returns:
    ///   - `Ok(element)` on authorized deregister.
    ///   - `Err(PinContextError::NotFound)` when the element does not exist.
    ///   - `Err(PinContextError::PemcRequiresOwner)` on authorization failure.
    pub fn element_deregister(
        &self,
        element_id: &str,
        caller_supi: Option<&str>,
    ) -> Result<PinElement, PinContextError> {
        let mut pins = self
            .pin_networks
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let mut elements = self
            .elements
            .write()
            .map_err(|_| PinContextError::NotFound)?;

        // Resolve the element's owning PIN, then authorize against it.
        let pin_id = match elements.get(element_id) {
            Some(e) => e.pin_id.clone(),
            None => return Err(PinContextError::NotFound),
        };
        {
            // A dangling element whose PIN no longer exists: treat as not found.
            let pin = pins.get(&pin_id).ok_or(PinContextError::NotFound)?;
            if !caller_is_owner_or_pemc(pin, caller_supi.unwrap_or(""), &elements) {
                log::warn!(
                    "Element deregister denied: not from the owner or a PEMC of PIN {pin_id} \
                     (element={element_id})"
                );
                return Err(PinContextError::PemcRequiresOwner);
            }
        }

        let element = remove_element_locked(&mut pins, &mut elements, element_id)
            .ok_or(PinContextError::NotFound)?;
        log::info!("PIN Element deregistered: {element_id}");
        Ok(element)
    }

    /// Reset an element's keep-alive timestamp (PIND-09). Accepts a heartbeat
    /// from the PINE/PEMC/PEGC and slides its liveness deadline forward.
    ///
    /// #1873: the element must belong to `pin_id` (the `{pinId}` path segment,
    /// else `NotFound`), and the caller must be the element itself (its hosting
    /// UE), the PIN owner or a PEMC of the PIN (else `PemcRequiresOwner`), so a
    /// stale or foreign PINE cannot keep another owner's element alive.
    pub fn element_heartbeat(
        &self,
        pin_id: &str,
        element_id: &str,
        caller_supi: Option<&str>,
    ) -> Result<(), PinContextError> {
        let mut pins = self
            .pin_networks
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let mut elements = self
            .elements
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        authorize_element_caller(&pins, &elements, Some(pin_id), element_id, caller_supi)?;
        log::debug!("PIN Element heartbeat: {element_id}");
        set_available_locked(&mut pins, &mut elements, element_id, true, now_epoch_secs());
        Ok(())
    }

    /// A PEMC tells that an element of its PIN, whose heartbeats it gets, is gone
    /// or back (#3135; TS 23.542 §8.5.12.1). Only for the owner and the PEMCs.
    pub fn element_set_available(
        &self,
        pin_id: &str,
        element_id: &str,
        available: bool,
        caller_supi: Option<&str>,
    ) -> Result<(), PinContextError> {
        let mut pins = self
            .pin_networks
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let mut elements = self
            .elements
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        let pin = pins.get(pin_id).ok_or(PinContextError::NotFound)?;
        if !caller_is_owner_or_pemc(pin, caller_supi.unwrap_or(""), &elements) {
            return Err(PinContextError::PemcRequiresOwner);
        }
        if !pin.member_ids.iter().any(|id| id == element_id) {
            return Err(PinContextError::NotFound);
        }
        let now = now_epoch_secs();
        set_available_locked(&mut pins, &mut elements, element_id, available, now);
        Ok(())
    }

    /// Run one liveness reaper pass at wall-clock `now` (PIND-09).
    ///
    /// 1. A PEMC whose last heartbeat is older than its timer is not available, and
    ///    a secondary one takes over. The PEMCs, not the server, get the heartbeats
    ///    of the other elements (TS 23.542 §8.5.12.1).
    /// 2. If set, an element that is not available for long is removed.
    /// 3. A PIN past its expiration time is set inactive while it is valid, else
    ///    deleted (§8.5.13.1). Its PEMCs are told.
    fn reap(&self, now: u64) -> ReapStats {
        let mut stats = ReapStats::default();
        let (Ok(mut pins), Ok(mut owners), Ok(mut elements)) = (
            self.pin_networks.write(),
            self.owner_index.write(),
            self.elements.write(),
        ) else {
            return stats;
        };

        let silent: Vec<String> = elements
            .values()
            .filter(|e| {
                e.role == PinElementRole::Pemc
                    && e.is_available()
                    && e.heartbeat_timer > 0
                    && now.saturating_sub(e.last_heartbeat) > e.heartbeat_timer
            })
            .map(|e| e.element_id.clone())
            .collect();
        // All of them first: a silent PEMC does not take over from another one.
        stats.unavailable_pemcs = silent.len();
        let mut owners_of_silent = std::collections::HashSet::new();
        for id in &silent {
            mark_available(&mut elements, id, false, now);
            let pin = elements.get(id).and_then(|e| pins.get(&e.pin_id));
            owners_of_silent.extend(pin.map(|p| p.owner_supi.clone()));
        }
        for owner in owners_of_silent {
            settle_roles(&mut pins, &mut elements, &owner);
        }

        let gone: Vec<String> = elements
            .values()
            .filter(|_| self.element_removal_secs > 0)
            .filter(|e| {
                e.unavailable_since
                    .is_some_and(|t| now.saturating_sub(t) > self.element_removal_secs)
            })
            .map(|e| e.element_id.clone())
            .collect();
        for id in gone {
            if remove_element_locked(&mut pins, &mut elements, &id).is_some() {
                stats.removed_elements += 1;
                log::info!("PIN Element removed (not available for long): {id}");
            }
        }

        let expired: Vec<String> = pins
            .values()
            .filter(|p| p.expiration_time > 0 && now > p.expiration_time)
            .map(|p| p.pin_id.clone())
            .collect();
        for pin_id in expired {
            let Some(pin) = pins.get_mut(&pin_id) else {
                continue;
            };
            let uris = notification_uris(pin, &elements);
            let event = match pin.validity_end.filter(|end| *end > now) {
                Some(validity_end) => {
                    if !pin.active {
                        continue;
                    }
                    pin.active = false;
                    stats.deactivated_pins += 1;
                    log::info!("PIN deactivated (expired, still valid): {pin_id}");
                    PinEvent::Deactivated { validity_end }
                }
                None => {
                    remove_pin_locked(&mut pins, &mut owners, &mut elements, &pin_id);
                    stats.deleted_pins += 1;
                    log::info!("PIN deleted (expired): {pin_id}");
                    PinEvent::Deleted
                }
            };
            if !uris.is_empty() {
                stats.notices.push(PinNotice {
                    pin_id,
                    uris,
                    event,
                });
            }
        }

        stats
    }

    /// Run one reaper pass at the current wall-clock time (PIND-09). Invoked by
    /// the background reaper task.
    pub fn reap_now(&self) -> ReapStats {
        self.reap(now_epoch_secs())
    }

    /// Get a PIN element by ID
    /// [`Self::element_find`] for `caller`, authorised as heartbeat and relay
    /// are (#1953): the element itself, the PIN owner or a PEMC of its PIN.
    pub fn element_find_for(
        &self,
        element_id: &str,
        caller: Option<&str>,
    ) -> Result<PinElement, PinContextError> {
        let pins = self
            .pin_networks
            .read()
            .map_err(|_| PinContextError::NotFound)?;
        let elements = self
            .elements
            .read()
            .map_err(|_| PinContextError::NotFound)?;
        authorize_element_caller(&pins, &elements, None, element_id, caller)?;
        elements
            .get(element_id)
            .cloned()
            .ok_or(PinContextError::NotFound)
    }

    pub fn element_find(&self, element_id: &str) -> Option<PinElement> {
        self.elements.read().ok()?.get(element_id).cloned()
    }

    /// Discover elements in a PIN by capability.
    ///
    /// PIND-00: a poisoned lock returns an empty `Vec` instead of panicking.
    pub fn element_discover(&self, pin_id: &str, capability: Option<&str>) -> Vec<PinElement> {
        // Acquire pin_networks before elements to match the canonical lock order
        // (pins -> owners -> elements) used by pin_create/reap; taking elements
        // first would be an AB-BA deadlock vs those mutating paths.
        let pins = match self.pin_networks.read() {
            Ok(g) => g,
            Err(_) => {
                log::error!("element_discover: pin_networks lock poisoned; returning empty");
                return Vec::new();
            }
        };
        let elements = match self.elements.read() {
            Ok(g) => g,
            Err(_) => {
                log::error!("element_discover: elements lock poisoned; returning empty");
                return Vec::new();
            }
        };

        let pin = match pins.get(pin_id) {
            Some(p) => p,
            None => return vec![],
        };

        pin.member_ids
            .iter()
            .filter_map(|id| elements.get(id))
            .filter(|e| match capability {
                Some(cap) => e.capabilities.iter().any(|c| c == cap),
                None => true,
            })
            .cloned()
            .collect()
    }

    /// Set up communication relay path between elements (TS 23.542 §6).
    ///
    /// Authorization rule: relay semantics may only be assigned to a PEGC
    /// (gateway) element.
    ///
    /// Returns:
    ///   - `Ok(())` on success.
    ///   - `Err(PinContextError::NotFound)` when the element does not exist.
    ///   - `Err(PinContextError::RelayOnlyForPegc)` when the element is not a PEGC.
    ///
    /// #1873: only the PEGC itself (its hosting UE), the PIN owner or a PEMC of
    /// its PIN may set the relay path (else `PemcRequiresOwner`), checked before
    /// anything changes.
    pub fn element_set_relay(
        &self,
        element_id: &str,
        relay_path: Vec<String>,
        caller_supi: Option<&str>,
    ) -> Result<(), PinContextError> {
        let Ok(pins) = self.pin_networks.read() else {
            return Err(PinContextError::NotFound);
        };
        if let Ok(mut elements) = self.elements.write() {
            authorize_element_caller(&pins, &elements, None, element_id, caller_supi)?;
            match elements.get_mut(element_id) {
                None => Err(PinContextError::NotFound),
                Some(element) => {
                    if element.role != PinElementRole::Pegc {
                        log::warn!(
                            "Relay path denied on element {} (role={:?}): only PEGC allowed",
                            element_id,
                            element.role
                        );
                        return Err(PinContextError::RelayOnlyForPegc);
                    }
                    if !pins.get(&element.pin_id).is_some_and(|p| p.active) {
                        return Err(PinContextError::PinNotActive);
                    }
                    element.relay_path = relay_path;
                    Ok(())
                }
            }
        } else {
            Err(PinContextError::NotFound)
        }
    }

    pub fn element_count(&self) -> usize {
        self.elements.read().map(|e| e.len()).unwrap_or(0)
    }
}

/// Remove an element from the elements map and its owning PIN's member list,
/// then settle the roles (§8.5.10). Returns the removed element, or `None` if it
/// did not exist.
fn remove_element_locked(
    pins: &mut HashMap<String, PersonalIotNetwork>,
    elements: &mut HashMap<String, PinElement>,
    element_id: &str,
) -> Option<PinElement> {
    let element = elements.remove(element_id)?;
    if let Some(pin) = pins.get_mut(&element.pin_id) {
        pin.member_ids.retain(|id| id != element_id);
        let owner = pin.owner_supi.clone();
        settle_roles(pins, elements, &owner);
    }
    Some(element)
}

/// Mark an element as available, by a sign of life at `now`, or as not available.
/// `true` if that is a change, after which the roles are to be settled.
fn mark_available(
    elements: &mut HashMap<String, PinElement>,
    element_id: &str,
    available: bool,
    now: u64,
) -> bool {
    let Some(element) = elements.get_mut(element_id) else {
        return false;
    };
    let changed = element.is_available() != available;
    if available {
        element.last_heartbeat = now;
        element.status = PinElementStatus::Active;
        element.unavailable_since = None;
    } else {
        element.status = PinElementStatus::Inactive;
        element.unavailable_since.get_or_insert(now);
    }
    if changed {
        log::info!("PIN Element {element_id}: available={available}");
    }
    changed
}

/// [`mark_available`] for one element, and settle the roles.
fn set_available_locked(
    pins: &mut HashMap<String, PersonalIotNetwork>,
    elements: &mut HashMap<String, PinElement>,
    element_id: &str,
    available: bool,
    now: u64,
) {
    if !mark_available(elements, element_id, available, now) {
        return;
    }
    let owner = elements
        .get(element_id)
        .and_then(|e| pins.get(&e.pin_id))
        .map(|p| p.owner_supi.clone());
    if let Some(owner) = owner {
        settle_roles(pins, elements, &owner);
    }
}

impl Default for PinContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global PIN context
static GLOBAL_PIN_CONTEXT: std::sync::OnceLock<Arc<RwLock<PinContext>>> =
    std::sync::OnceLock::new();

pub fn pin_self() -> Arc<RwLock<PinContext>> {
    GLOBAL_PIN_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(PinContext::new())))
        .clone()
}

pub fn pin_context_init(max_pins: usize, lifetime_secs: u64, heartbeat_secs: u64) {
    let ctx = pin_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_pins);
        context.set_lifecycle_defaults(lifetime_secs, heartbeat_secs);
    };
}

pub fn pin_context_final() {
    let ctx = pin_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a registration with the mandatory PINE Address + Port supplied
    /// (the context layer does not re-validate mandatory presence — that is the
    /// HTTP handler's job, PIND-05).
    fn reg(t: PinElementType, caps: Vec<String>, host: Option<String>) -> PinElementRegistration {
        PinElementRegistration::new(t, "10.0.0.9", 9000)
            .with_capabilities(caps)
            .with_host_supi(host)
    }

    fn named(name: &str) -> PinProfileChange {
        PinProfileChange {
            name: Some(name.into()),
            ..Default::default()
        }
    }

    fn allowing(ue: &str) -> PinProfileChange {
        PinProfileChange {
            allowed_ue_ids: Some(vec![ue.into()]),
            ..Default::default()
        }
    }

    #[test]
    fn test_pin_context_new() {
        let ctx = PinContext::new();
        assert!(!ctx.is_initialized());
        assert_eq!(ctx.pin_count(), 0);
    }

    #[test]
    fn test_pin_create_delete() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx
            .pin_create("imsi-001010000000001", named("My Smart Home"))
            .unwrap();
        assert!(pin.active);
        assert_eq!(ctx.pin_count(), 1);

        let found = ctx.pin_find(&pin.pin_id);
        assert!(found.is_some());

        // PIND-04: delete now requires an authorized caller (the owner).
        ctx.pin_delete(&pin.pin_id, Some("imsi-001010000000001"))
            .unwrap();
        assert_eq!(ctx.pin_count(), 0);
    }

    #[test]
    fn test_pins_by_owner() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        ctx.pin_create("imsi-001010000000001", named("Home PIN"))
            .ok();
        ctx.pin_create("imsi-001010000000001", named("Office PIN"))
            .ok();
        ctx.pin_create("imsi-001010000000002", named("Other PIN"))
            .ok();

        let owned = ctx.pins_by_owner("imsi-001010000000001");
        assert_eq!(owned.len(), 2);
    }

    #[test]
    fn test_element_register_gateway() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx
            .pin_create("imsi-001010000000001", named("Smart Home"))
            .unwrap();

        let gw = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::Gateway,
                    vec!["relay".to_string(), "routing".to_string()],
                    Some("imsi-001010000000001".to_string()),
                ),
                Some("imsi-001010000000001"),
            )
            .unwrap();

        assert_eq!(gw.element_type, PinElementType::Gateway);
        assert_eq!(gw.role, PinElementRole::Pegc);
        assert_eq!(gw.pegc_rank, Some(PegcRank::Default));
        assert_eq!(ctx.element_count(), 1);

        // The gateway should be the PIN default PEGC (PIND-07).
        let pin = ctx.pin_find(&pin.pin_id).unwrap();
        assert_eq!(pin.default_pegc_id, Some(gw.element_id.clone()));
    }

    #[test]
    fn test_element_discover() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx
            .pin_create("imsi-001010000000001", named("Smart Home"))
            .unwrap();

        ctx.element_register(
            &pin.pin_id,
            reg(
                PinElementType::Element,
                vec!["temperature".to_string(), "humidity".to_string()],
                None,
            ),
            None,
        )
        .ok();
        ctx.element_register(
            &pin.pin_id,
            reg(PinElementType::Element, vec!["camera".to_string()], None),
            None,
        )
        .ok();

        let all = ctx.element_discover(&pin.pin_id, None);
        assert_eq!(all.len(), 2);

        let sensors = ctx.element_discover(&pin.pin_id, Some("temperature"));
        assert_eq!(sensors.len(), 1);

        let cameras = ctx.element_discover(&pin.pin_id, Some("camera"));
        assert_eq!(cameras.len(), 1);
    }

    // ── PIND-05: mandatory PINE address/port are stored and surfaced ─────────
    #[test]
    fn element_register_stores_address_and_port() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        let elem = ctx
            .element_register(
                &pin.pin_id,
                PinElementRegistration::new(PinElementType::Element, "192.0.2.7", 5683)
                    .with_capabilities(vec!["coap".to_string()]),
                None,
            )
            .unwrap();

        let found = ctx.element_find(&elem.element_id).unwrap();
        assert_eq!(found.pine_address.as_deref(), Some("192.0.2.7"));
        assert_eq!(found.port, Some(5683));
        // PIND-06: a PIN client ID is assigned and distinct from the resource id.
        assert!(found.pin_client_id.starts_with("pinc-"));
        assert_ne!(found.pin_client_id, found.element_id);
    }

    // ── PIND-06: PIN client ID assignment + role gating ─────────────────────
    #[test]
    fn test_pemc_registration_owner_allowed() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        // Owner registers a PEMC → granted, role Pemc, Primary rank.
        let elem = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-owner-001".to_string()),
                ),
                Some("imsi-owner-001"),
            )
            .unwrap();
        assert_eq!(elem.role, PinElementRole::Pemc);
        assert_eq!(elem.pemc_rank, Some(PemcRank::Primary));
    }

    #[test]
    fn test_pemc_registration_non_owner_downgraded_to_regular() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx
            .pin_create("imsi-owner-001", allowing("imsi-attacker-999"))
            .unwrap();

        // PIND-06: a non-owner requesting PEMC is downgraded to Regular, NOT
        // rejected — registration still succeeds and yields a PIN client ID.
        let elem = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-attacker-999".to_string()),
                ),
                Some("imsi-attacker-999"),
            )
            .unwrap();
        assert_eq!(elem.role, PinElementRole::Regular);
        assert!(elem.pemc_rank.is_none());
        assert!(!elem.pin_client_id.is_empty());
    }

    #[test]
    fn test_pemc_registration_absent_caller_downgraded() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        // No caller identity → downgraded to Regular (PIND-06).
        let elem = ctx
            .element_register(
                &pin.pin_id,
                reg(PinElementType::ManagementEntity, vec![], None),
                None,
            )
            .unwrap();
        assert_eq!(elem.role, PinElementRole::Regular);
    }

    #[test]
    fn unauthorized_role_is_not_promotable_to_pemc_privilege() {
        // A downgraded (Regular) caller must NOT gain PEMC delete privilege.
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx
            .pin_create("imsi-owner-001", allowing("imsi-attacker-999"))
            .unwrap();
        ctx.element_register(
            &pin.pin_id,
            reg(
                PinElementType::ManagementEntity,
                vec![],
                Some("imsi-attacker-999".to_string()),
            ),
            Some("imsi-attacker-999"),
        )
        .unwrap();
        // The attacker holds only a Regular element → cannot delete the PIN.
        assert_eq!(
            ctx.pin_delete(&pin.pin_id, Some("imsi-attacker-999"))
                .unwrap_err(),
            PinContextError::PemcRequiresOwner
        );
    }

    // ── PIND-07: PEMC primary/secondary + PEGC default/backup + take-over ────
    #[test]
    fn two_pemcs_yield_primary_then_secondary() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        let first = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-owner-001".to_string()),
                ),
                Some("imsi-owner-001"),
            )
            .unwrap();
        let second = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-owner-001".to_string()),
                ),
                Some("imsi-owner-001"),
            )
            .unwrap();

        assert_eq!(first.pemc_rank, Some(PemcRank::Primary));
        assert_eq!(second.pemc_rank, Some(PemcRank::Secondary));
        let pin = ctx.pin_find(&pin.pin_id).unwrap();
        assert_eq!(
            pin.primary_pemc_id.as_deref(),
            Some(first.element_id.as_str())
        );
    }

    #[test]
    fn pemc_takeover_promotes_secondary_on_primary_deregister() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        let primary = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-owner-001".to_string()),
                ),
                Some("imsi-owner-001"),
            )
            .unwrap();
        let secondary = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-owner-001".to_string()),
                ),
                Some("imsi-owner-001"),
            )
            .unwrap();

        // Deregister the primary → the secondary takes over (§8.5.10).
        ctx.element_deregister(&primary.element_id, Some("imsi-owner-001"))
            .unwrap();

        let pin = ctx.pin_find(&pin.pin_id).unwrap();
        assert_eq!(
            pin.primary_pemc_id.as_deref(),
            Some(secondary.element_id.as_str())
        );
        let promoted = ctx.element_find(&secondary.element_id).unwrap();
        assert_eq!(promoted.pemc_rank, Some(PemcRank::Primary));
    }

    #[test]
    fn pegc_default_backup_and_takeover() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        let default_gw = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::Gateway,
                    vec!["relay".to_string()],
                    Some("imsi-owner-001".to_string()),
                ),
                Some("imsi-owner-001"),
            )
            .unwrap();
        let backup_gw = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::Gateway,
                    vec!["relay".to_string()],
                    Some("imsi-owner-001".to_string()),
                ),
                Some("imsi-owner-001"),
            )
            .unwrap();

        assert_eq!(default_gw.pegc_rank, Some(PegcRank::Default));
        assert_eq!(backup_gw.pegc_rank, Some(PegcRank::Backup));
        // Multiple PEGCs coexist.
        assert_eq!(ctx.element_count(), 2);

        // Deregister the default → the backup is promoted to default.
        ctx.element_deregister(&default_gw.element_id, Some("imsi-owner-001"))
            .unwrap();
        let pin = ctx.pin_find(&pin.pin_id).unwrap();
        assert_eq!(
            pin.default_pegc_id.as_deref(),
            Some(backup_gw.element_id.as_str())
        );
        let promoted = ctx.element_find(&backup_gw.element_id).unwrap();
        assert_eq!(promoted.pegc_rank, Some(PegcRank::Default));
    }

    // ── PIND-08: PEGC candidate selection at PIN create ─────────────────────
    #[test]
    fn pin_create_selects_registered_gateway_as_default_pegc() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        // Bootstrap PIN with an in-PIN gateway element for the owner.
        let pin1 = ctx.pin_create("imsi-owner-gw", named("First")).unwrap();
        let gw = ctx
            .element_register(
                &pin1.pin_id,
                reg(
                    PinElementType::Gateway,
                    vec!["relay".to_string()],
                    Some("imsi-owner-gw".to_string()),
                ),
                Some("imsi-owner-gw"),
            )
            .unwrap();

        // A new PIN for the same owner selects that gateway as default PEGC.
        let pin2 = ctx.pin_create("imsi-owner-gw", named("Second")).unwrap();
        assert_eq!(
            pin2.default_pegc_id.as_deref(),
            Some(gw.element_id.as_str())
        );
    }

    #[test]
    fn pin_create_pemc_as_pegc_fallback() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin1 = ctx.pin_create("imsi-owner-pemc", named("First")).unwrap();
        let pemc = ctx
            .element_register(
                &pin1.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-owner-pemc".to_string()),
                ),
                Some("imsi-owner-pemc"),
            )
            .unwrap();

        // No gateway exists → PEMC-as-PEGC fallback selects the PEMC.
        let pin2 = ctx.pin_create("imsi-owner-pemc", named("Second")).unwrap();
        assert_eq!(
            pin2.default_pegc_id.as_deref(),
            Some(pemc.element_id.as_str())
        );
    }

    #[test]
    fn pin_create_no_pegc_available_when_required() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        ctx.set_require_pegc_at_create(true);

        // A fresh owner with no registered elements cannot get a PEGC.
        let err = ctx
            .pin_create("imsi-fresh-owner", named("Home"))
            .unwrap_err();
        assert_eq!(err, PinContextError::NoPegcAvailable);
        assert_eq!(ctx.pin_count(), 0);
    }

    #[test]
    fn pin_create_succeeds_without_pegc_when_not_required() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        // Default: require_pegc_at_create = false → a fresh owner can bootstrap.
        let pin = ctx.pin_create("imsi-fresh-owner", named("Home")).unwrap();
        assert!(pin.default_pegc_id.is_none());
    }

    // ── PIND-09: heartbeat reset + reaper expiry ────────────────────────────
    #[test]
    fn element_heartbeat_resets_last_seen() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();
        let elem = ctx
            .element_register(
                &pin.pin_id,
                reg(PinElementType::Element, vec![], None),
                None,
            )
            .unwrap();

        // Force the element stale, then heartbeat to refresh last_heartbeat.
        {
            let mut elements = ctx.elements.write().unwrap();
            elements.get_mut(&elem.element_id).unwrap().last_heartbeat = 0;
        }
        ctx.element_heartbeat(&pin.pin_id, &elem.element_id, Some("imsi-owner-001"))
            .unwrap();
        let refreshed = ctx.element_find(&elem.element_id).unwrap();
        assert!(
            refreshed.last_heartbeat > 0,
            "heartbeat must refresh last_seen"
        );
    }

    #[test]
    fn reaper_deletes_expired_pin() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        ctx.set_lifecycle_defaults(3600, 30);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        let future = now_epoch_secs() + 7200; // past the 1h lifetime
        let stats = ctx.reap(future);
        assert_eq!(stats.deleted_pins, 1);
        assert!(ctx.pin_find(&pin.pin_id).is_none());
    }

    /// An element of `kind` that the owner of the PIN registered.
    fn add(ctx: &PinContext, pin: &str, kind: PinElementType, owner: &str) -> String {
        ctx.element_register(pin, reg(kind, vec![], Some(owner.into())), Some(owner))
            .unwrap()
            .element_id
    }

    fn default_pegc(ctx: &PinContext, pin: &str) -> Option<String> {
        ctx.pin_find(pin).unwrap().default_pegc_id
    }

    const OWNER: &str = "imsi-001010000003134";

    fn context(lifetime: u64, heartbeat: u64) -> PinContext {
        let mut ctx = PinContext::new();
        ctx.init(64);
        ctx.set_lifecycle_defaults(lifetime, heartbeat);
        ctx
    }

    fn new_pin(ctx: &PinContext, name: &str) -> String {
        ctx.pin_create(OWNER, named(name)).unwrap().pin_id
    }

    /// #3134: PIN "Two" has the gateway of PIN "One". Whatever takes the gateway
    /// away, "Two" does not keep it, the next gateway that registers in it is its
    /// default, and its elements follow.
    #[test]
    fn a_shared_gateway_that_is_gone_is_no_default_anywhere_3134() {
        type Loss = fn(&PinContext, &str, &str);
        let losses: [(&str, Loss); 3] = [
            ("removal", |ctx, _, gateway| {
                ctx.element_deregister(gateway, Some(OWNER)).unwrap();
            }),
            ("deletion of its PIN", |ctx, one, _| {
                ctx.pin_delete(one, Some(OWNER)).unwrap();
            }),
            ("expiry of its PIN", |ctx, one, _| {
                ctx.pin_networks
                    .write()
                    .unwrap()
                    .get_mut(one)
                    .unwrap()
                    .expiration_time = 1;
                assert_eq!(ctx.reap(now_epoch_secs()).deleted_pins, 1);
            }),
        ];
        for (what, lose) in losses {
            let ctx = context(3600, 30);
            let one = new_pin(&ctx, "One");
            let shared = add(&ctx, &one, PinElementType::Gateway, OWNER);
            let two = new_pin(&ctx, "Two");
            assert_eq!(default_pegc(&ctx, &two), Some(shared.clone()));
            let sensor = add(&ctx, &two, PinElementType::Element, OWNER);
            let gateway_of = |id: &str| ctx.element_find(id).unwrap().gateway_id;
            assert_eq!(gateway_of(&sensor), Some(shared.clone()));

            lose(&ctx, &one, &shared);
            assert_eq!(default_pegc(&ctx, &two), None, "{what}");
            assert_eq!(gateway_of(&sensor), None, "{what}");

            let next = add(&ctx, &two, PinElementType::Gateway, OWNER);
            assert_eq!(default_pegc(&ctx, &two), Some(next.clone()), "{what}");
            assert_eq!(gateway_of(&sensor), Some(next.clone()), "{what}");
            let rank = ctx.element_find(&next).unwrap().pegc_rank;
            assert_eq!(rank, Some(PegcRank::Default), "{what}");
        }
    }

    /// #3134: the PIN's own gateway takes over before one of another PIN, and a
    /// gateway of another owner never does.
    #[test]
    fn the_own_gateway_takes_over_first_3134() {
        let ctx = context(3600, 30);
        let stranger = "imsi-001010000003199";
        let theirs = ctx.pin_create(stranger, named("Theirs")).unwrap().pin_id;
        add(&ctx, &theirs, PinElementType::Gateway, stranger);
        let one = new_pin(&ctx, "One");
        let first = add(&ctx, &one, PinElementType::Gateway, OWNER);
        let second = add(&ctx, &one, PinElementType::Gateway, OWNER);
        let two = new_pin(&ctx, "Two");
        let own = add(&ctx, &two, PinElementType::Gateway, OWNER);
        assert_eq!(default_pegc(&ctx, &two), Some(first.clone()));
        ctx.element_deregister(&first, Some(OWNER)).unwrap();
        assert_eq!(default_pegc(&ctx, &one), Some(second.clone()));
        assert_eq!(default_pegc(&ctx, &two), Some(own.clone()));
        ctx.element_deregister(&own, Some(OWNER)).unwrap();
        assert_eq!(default_pegc(&ctx, &two), Some(second.clone()));
        ctx.element_deregister(&second, Some(OWNER)).unwrap();
        assert_eq!(default_pegc(&ctx, &one), None);
        assert_eq!(default_pegc(&ctx, &two), None);
    }

    /// #3134: a gateway replaces a PEMC that was chosen because there was none.
    #[test]
    fn a_gateway_replaces_the_pemc_that_stood_in_3134() {
        let ctx = context(3600, 30);
        let one = new_pin(&ctx, "One");
        let pemc = add(&ctx, &one, PinElementType::ManagementEntity, OWNER);
        let two = new_pin(&ctx, "Two");
        add(&ctx, &two, PinElementType::Element, OWNER);
        assert_eq!(default_pegc(&ctx, &two), Some(pemc));
        let gateway = add(&ctx, &two, PinElementType::Gateway, OWNER);
        assert_eq!(default_pegc(&ctx, &two), Some(gateway));
    }

    /// #3135 (TS 23.542 §8.5.12.1): the PEMC gets the heartbeats of elements and
    /// gateways, so the server does not miss them.
    #[test]
    fn only_a_silent_pemc_is_not_available_3135() {
        let ctx = context(3600, 30);
        let pin = new_pin(&ctx, "Home");
        let sensor = add(&ctx, &pin, PinElementType::Element, OWNER);
        let gateway = add(&ctx, &pin, PinElementType::Gateway, OWNER);
        let first = add(&ctx, &pin, PinElementType::ManagementEntity, OWNER);
        let second = add(&ctx, &pin, PinElementType::ManagementEntity, OWNER);
        let now = now_epoch_secs();
        let last_heartbeat = |id: &str, at| {
            ctx.elements
                .write()
                .unwrap()
                .get_mut(id)
                .unwrap()
                .last_heartbeat = at;
        };
        for id in [&sensor, &gateway, &first] {
            last_heartbeat(id, now - 30);
        }
        last_heartbeat(&second, now);
        assert_eq!(ctx.reap(now), ReapStats::default(), "30 s is in time");
        let stats = ctx.reap(now + 1);
        assert_eq!(stats.unavailable_pemcs, 1);
        assert_eq!((stats.removed_elements, ctx.element_count()), (0, 4));

        let found = |id: &str| ctx.element_find(id).unwrap();
        assert!(!found(&first).is_available());
        assert_eq!(found(&first).status, PinElementStatus::Inactive);
        assert_eq!(found(&first).pemc_rank, Some(PemcRank::Secondary));
        assert_eq!(found(&second).pemc_rank, Some(PemcRank::Primary));
        assert!(found(&sensor).is_available() && found(&gateway).is_available());
        let primary = || ctx.pin_find(&pin).unwrap().primary_pemc_id;
        assert_eq!(primary(), Some(second.clone()));
        assert_eq!(ctx.reap(now + 2), ReapStats::default(), "counted once");

        // It comes back, and is the second one now.
        ctx.element_heartbeat(&pin, &first, Some(OWNER)).unwrap();
        assert!(found(&first).is_available());
        assert_eq!(primary(), Some(second.clone()));
        // With nobody to take over, a silent PEMC stays the primary one.
        let stats = ctx.reap(now + 1000);
        assert_eq!(stats.unavailable_pemcs, 2);
        assert_eq!(primary(), Some(second));
        let third = add(&ctx, &pin, PinElementType::ManagementEntity, OWNER);
        assert_eq!(primary(), Some(third));
    }

    /// #3368: a plain element sent no heartbeat to the server before it became the PEMC.
    #[test]
    fn a_new_pemc_is_not_silent_at_once_3368() {
        let ctx = context(3600, 30);
        let pin = new_pin(&ctx, "Home");
        let first = add(&ctx, &pin, PinElementType::ManagementEntity, OWNER);
        let next = add(&ctx, &pin, PinElementType::Element, OWNER);
        let mut elements = ctx.elements.write().unwrap();
        let element = elements.get_mut(&next).unwrap();
        element.last_heartbeat = 0;
        element.capabilities = vec!["PEMC".into()];
        drop(elements);
        let change = handover::RoleChange {
            requester: first.clone(),
            role: PinElementRole::Pemc,
            predecessor: first,
            successor: Some(next.clone()),
            additional_pemcs: vec![],
        };
        ctx.role_hand_over(&pin, &change, &next, Some(OWNER))
            .unwrap();
        assert_eq!(ctx.reap(now_epoch_secs()), ReapStats::default());
        assert_eq!(ctx.pin_find(&pin).unwrap().primary_pemc_id, Some(next));
    }

    #[test]
    fn a_heartbeat_timer_of_zero_is_no_timer_3135() {
        let ctx = context(86_400, 0);
        let pin = new_pin(&ctx, "Home");
        add(&ctx, &pin, PinElementType::ManagementEntity, OWNER);
        assert_eq!(ctx.reap(now_epoch_secs() + 10_000), ReapStats::default());
    }

    /// #3135: a PEMC reports a gateway that is gone; a stranger, or the gateway
    /// itself, does not.
    #[test]
    fn a_pemc_reports_an_element_that_is_gone_3135() {
        let ctx = context(3600, 30);
        let pin = new_pin(&ctx, "Home");
        let other = new_pin(&ctx, "Other");
        let host = "imsi-001010000003135";
        let gateway = ctx
            .element_register(
                &pin,
                reg(PinElementType::Gateway, vec![], Some(host.into())),
                Some(OWNER),
            )
            .unwrap()
            .element_id;
        let backup = add(&ctx, &pin, PinElementType::Gateway, OWNER);
        for caller in [None, Some(""), Some(host), Some("imsi-001010000003199")] {
            assert_eq!(
                ctx.element_set_available(&pin, &gateway, false, caller),
                Err(PinContextError::PemcRequiresOwner)
            );
        }
        assert_eq!(
            ctx.element_set_available(&other, &gateway, false, Some(OWNER)),
            Err(PinContextError::NotFound)
        );
        assert_eq!(default_pegc(&ctx, &pin), Some(gateway.clone()));
        ctx.element_set_available(&pin, &gateway, false, Some(OWNER))
            .unwrap();
        assert_eq!(default_pegc(&ctx, &pin), Some(backup.clone()));
        assert!(!ctx.element_find(&gateway).unwrap().is_available());
        ctx.element_set_available(&pin, &gateway, true, Some(OWNER))
            .unwrap();
        assert!(ctx.element_find(&gateway).unwrap().is_available());
        assert_eq!(default_pegc(&ctx, &pin), Some(backup));
    }

    #[test]
    fn an_element_that_is_long_gone_is_removed_only_if_set_3135() {
        for (after, left) in [(0, 2), (600, 1)] {
            let mut ctx = context(1_000_000, 30);
            ctx.set_limits(16, 256, after);
            let pin = new_pin(&ctx, "Home");
            let gone = add(&ctx, &pin, PinElementType::Element, OWNER);
            add(&ctx, &pin, PinElementType::Element, OWNER);
            ctx.element_set_available(&pin, &gone, false, Some(OWNER))
                .unwrap();
            let since = ctx.element_find(&gone).unwrap().unavailable_since.unwrap();
            assert_eq!(ctx.reap(since + 600).removed_elements, 0);
            assert_eq!(ctx.reap(since + 601).removed_elements, 2 - left);
            assert_eq!(ctx.pin_find(&pin).unwrap().member_ids.len(), left);
        }
    }

    /// #3136 (TS 23.542 §8.5.3.2.3): the creator and the PEMCs hear of the end,
    /// each once.
    #[test]
    fn the_pemcs_are_told_that_their_pin_is_deleted_3136() {
        let ctx = context(3600, 0);
        let uri = |n: u8| format!("https://pemc-{n}.example/n");
        let mut profile = named("Home");
        profile.notification_uri = Some(Some(uri(1)));
        let pin = ctx.pin_create(OWNER, profile).unwrap();
        new_pin(&ctx, "Without an address");
        for (kind, n) in [
            (PinElementType::ManagementEntity, 1),
            (PinElementType::ManagementEntity, 2),
            (PinElementType::Element, 3),
        ] {
            let mut element = reg(kind, vec![], None);
            element.notification_uri = Some(uri(n));
            ctx.element_register(&pin.pin_id, element, Some(OWNER))
                .unwrap();
        }
        assert_eq!(ctx.reap(pin.expiration_time), ReapStats::default());
        let stats = ctx.reap(pin.expiration_time + 5);
        assert_eq!(stats.deleted_pins, 2);
        let told = PinNotice {
            pin_id: pin.pin_id,
            uris: vec![uri(1), uri(2)],
            event: PinEvent::Deleted,
        };
        assert_eq!(stats.notices, [told]);
        assert_eq!((ctx.pin_count(), ctx.element_count()), (0, 0));
    }

    #[test]
    fn the_life_of_a_pin_is_extended_within_the_limit_3136() {
        let ctx = context(3600, 0);
        let pin = ctx.pin_create(OWNER, named("Home")).unwrap();
        let later = pin.expiration_time - 100;
        let extend = |time, caller| {
            let change = PinChange {
                expiration_time: Some(time),
                ..Default::default()
            };
            ctx.pin_update_at(&pin.pin_id, change, caller, later)
        };
        for caller in [None, Some("imsi-001010000003199")] {
            assert_eq!(
                extend(later + 200, caller).unwrap_err(),
                PinContextError::PemcRequiresOwner
            );
        }
        let granted = |time| extend(time, Some(OWNER)).unwrap().expiration_time;
        assert_eq!(granted(later + 200), later + 200);
        assert_eq!(granted(u64::MAX), later + 3600);
        assert_eq!(ctx.reap(pin.expiration_time + 1).deleted_pins, 0);
        assert_eq!(ctx.reap(later + 3601).deleted_pins, 1);
        assert_eq!(
            extend(later + 9000, Some(OWNER)).unwrap_err(),
            PinContextError::NotFound
        );
    }

    /// #3136 (TS 23.542 §8.5.13.1): an expired PIN that is still valid is not
    /// active. Nothing joins it until it is activated again.
    #[test]
    fn a_valid_pin_is_deactivated_and_activated_again_3136() {
        let ctx = context(3600, 0);
        let mut profile = named("Home");
        profile.notification_uri = Some(Some("https://pemc.example/n".into()));
        profile.validity_duration = Some(Some(10_000));
        let pin = ctx.pin_create(OWNER, profile).unwrap();
        let validity_end = pin.validity_end.unwrap();
        let gateway = add(&ctx, &pin.pin_id, PinElementType::Gateway, OWNER);
        let expired = pin.expiration_time + 1;

        let stats = ctx.reap(expired);
        assert_eq!((stats.deactivated_pins, stats.deleted_pins), (1, 0));
        assert_eq!(
            stats.notices[0].event,
            PinEvent::Deactivated { validity_end }
        );
        assert_eq!(ctx.reap(expired + 1), ReapStats::default(), "told once");
        let join = || {
            ctx.element_register(
                &pin.pin_id,
                reg(PinElementType::Element, vec![], None),
                Some(OWNER),
            )
            .map(|_| ())
        };
        let relay = || ctx.element_set_relay(&gateway, vec![], Some(OWNER));
        assert_eq!(join(), Err(PinContextError::PinNotActive));
        assert_eq!(relay(), Err(PinContextError::PinNotActive));

        let activate = |active, now| {
            let change = PinChange {
                active: Some(active),
                ..Default::default()
            };
            ctx.pin_update_at(&pin.pin_id, change, Some(OWNER), now)
                .unwrap()
        };
        let again = activate(true, expired + 100);
        assert!(again.active);
        assert_eq!(again.expiration_time, expired + 100 + 3600);
        assert_eq!((join(), relay()), (Ok(()), Ok(())));
        // Deactivated by its PEMC before its time is over.
        let off = activate(false, expired + 200);
        assert_eq!(
            (off.active, off.expiration_time),
            (false, again.expiration_time)
        );
        assert_eq!(join(), Err(PinContextError::PinNotActive));
        // No longer valid: deleted.
        assert_eq!(ctx.reap(validity_end).deleted_pins, 1);
    }

    /// #3138 (TS 23.542 §6.3.5, §8.10.2.2): who may add an element, and how many.
    #[test]
    fn an_element_is_added_by_whom_the_pin_allows_3138() {
        let mut ctx = context(3600, 30);
        ctx.set_limits(16, 3, 0);
        let mut profile = named("Home");
        profile.allowed_ue_ids = Some(vec!["imsi-friend".into()]);
        let pin = ctx.pin_create(OWNER, profile).unwrap().pin_id;
        let join = |caller: &str, kind| {
            ctx.element_register(&pin, reg(kind, vec![], Some(caller.into())), Some(caller))
                .map(|e| e.role)
        };
        let element = PinElementType::Element;
        for stranger in ["imsi-stranger", ""] {
            assert_eq!(
                join(stranger, element),
                Err(PinContextError::ElementNotAllowed)
            );
        }
        assert_eq!(join("imsi-friend", element), Ok(PinElementRole::Regular));
        assert_eq!(
            join(OWNER, PinElementType::ManagementEntity),
            Ok(PinElementRole::Pemc)
        );
        assert_eq!(join(OWNER, element), Ok(PinElementRole::Regular));
        assert_eq!(
            join(OWNER, element),
            Err(PinContextError::MaxElementsReached)
        );
        assert_eq!(ctx.element_count(), 3);
    }

    /// #3139: one owner does not take all PINs, and leaves nothing behind.
    #[test]
    fn an_owner_has_a_limit_and_leaves_no_entry_3139() {
        let mut ctx = context(3600, 30);
        ctx.set_limits(2, 256, 0);
        let one = new_pin(&ctx, "One");
        new_pin(&ctx, "Two");
        assert_eq!(
            ctx.pin_create(OWNER, named("Three")).unwrap_err(),
            PinContextError::MaxPinsPerOwnerReached
        );
        ctx.pin_create("imsi-other", named("Theirs")).unwrap();
        ctx.pin_delete(&one, Some(OWNER)).unwrap();
        new_pin(&ctx, "Three");
        assert_eq!(ctx.reap(now_epoch_secs() + 4000).deleted_pins, 3);
        assert!(ctx.owner_index.read().unwrap().is_empty());
    }

    /// #3140: no log call of this crate names a subscriber.
    #[test]
    fn no_log_call_names_a_subscriber_3140() {
        let mut calls = 0;
        for source in [
            include_str!("context.rs"),
            include_str!("main.rs"),
            include_str!("notify.rs"),
        ] {
            for (at, _) in source.match_indices("log::") {
                let call = &source[at + "log::".len()..];
                if !["error!(", "warn!(", "info!(", "debug!("]
                    .iter()
                    .any(|m| call.starts_with(m))
                {
                    continue;
                }
                let call = &call[..call.find(");").unwrap_or(call.len())];
                calls += 1;
                for word in ["supi", "{owner", "{caller", "{ue_id", " caller,", " owner,"] {
                    assert!(!call.contains(word), "a log call has {word}: {call}");
                }
            }
        }
        assert!(calls > 25, "the source is read: {calls}");
    }

    // ── Relay authorization (carried forward) ───────────────────────────────
    #[test]
    fn test_relay_set_on_pegc_allowed() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx
            .pin_create("imsi-001010000000001", named("Smart Home"))
            .unwrap();
        let gw = ctx
            .element_register(
                &pin.pin_id,
                reg(PinElementType::Gateway, vec!["relay".to_string()], None).with_host_supi(None),
                Some("imsi-001010000000001"),
            )
            .unwrap();

        let result = ctx.element_set_relay(
            &gw.element_id,
            vec!["pe-upstream".to_string()],
            Some("imsi-001010000000001"),
        );
        assert!(result.is_ok(), "relay on PEGC should succeed");

        let found = ctx.element_find(&gw.element_id).unwrap();
        assert_eq!(found.relay_path, vec!["pe-upstream".to_string()]);
    }

    #[test]
    fn test_relay_set_on_plain_element_denied() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx
            .pin_create("imsi-001010000000001", named("Smart Home"))
            .unwrap();
        let elem = ctx
            .element_register(
                &pin.pin_id,
                reg(PinElementType::Element, vec!["sensor".to_string()], None),
                None,
            )
            .unwrap();

        let result = ctx.element_set_relay(
            &elem.element_id,
            vec!["pe-gw".to_string()],
            Some("imsi-001010000000001"),
        );
        assert_eq!(
            result.unwrap_err(),
            PinContextError::RelayOnlyForPegc,
            "relay on plain element must be denied"
        );
    }

    /// #1873: IDs do not restart at 1, so a restart cannot hand a stale PINE's
    /// `pe-2` to another owner's element; and they still increase, so "lowest
    /// id" (PIND-07 take-over) keeps meaning "registered first".
    /// REVERT-VERIFIED: with `next_id` seeded at 1 again the two contexts (two
    /// process lifetimes) mint the same IDs and the disjointness assertion fails.
    #[test]
    fn ids_are_unique_across_a_restart_and_still_increase_1873() {
        let mint = || {
            let mut ctx = PinContext::new();
            ctx.init(8);
            let pin = ctx.pin_create("imsi-owner-1873", named("Home")).unwrap();
            let pe = ctx
                .element_register(
                    &pin.pin_id,
                    reg(PinElementType::Element, vec![], None),
                    None,
                )
                .unwrap();
            (pin.pin_id, pe.element_id, pe.pin_client_id)
        };
        let before = mint();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let after = mint(); // a later process
        for (a, b) in [
            (&before.0, &after.0),
            (&before.1, &after.1),
            (&before.2, &after.2),
        ] {
            assert_ne!(a, b, "an ID is reused after a restart");
        }
        assert_ne!(before.0, "pin-1");
        // #1953: within one process they still increase (PIND-07).
        assert!(id_seq(&before.0) < id_seq(&before.1) && id_seq(&before.1) < id_seq(&before.2));
    }

    /// #1953 (R32 on #1967 M1): one ID says nothing about the next: each
    /// carries its own 64 random bits, while the trailing sequence still orders
    /// them. REVERT-VERIFIED: with `alloc_id` back to `prefix-<seq>`, the
    /// random-part assertions fail.
    #[test]
    fn ids_are_unguessable_one_by_one_1953() {
        let mut ctx = PinContext::new();
        ctx.init(8);
        let a = ctx.pin_create("imsi-a-1953", named("Home")).unwrap().pin_id;
        let b = ctx.pin_create("imsi-b-1953", named("Home")).unwrap().pin_id;
        let random = |id: &str| id.split('-').nth(1).unwrap_or("").to_string();
        assert_eq!(random(&a).len(), 16, "{a}");
        assert!(random(&a).chars().all(|c| c.is_ascii_hexdigit()), "{a}");
        assert_ne!(random(&a), random(&b), "{a} {b}");
        assert_eq!(id_seq(&b), id_seq(&a) + 1, "the order is kept: {a} {b}");
    }

    /// #1953 (R32 on #1950): the seed is random, so it does not follow the
    /// clock: two contexts made in the same microsecond still differ.
    /// REVERT-VERIFIED: with the wall-clock seed restored, back-to-back
    /// contexts collide often enough that the 64-pair loop fails.
    #[test]
    fn the_id_seed_is_random_not_the_clock_1953() {
        let seeds: std::collections::HashSet<usize> = (0..64)
            .map(|_| PinContext::new().next_id.load(Ordering::SeqCst))
            .collect();
        assert_eq!(seeds.len(), 64, "seeds repeated: not random");
    }

    /// #1873: a heartbeat names its PIN and comes from the element itself or
    /// the PIN's owner/PEMC; a foreign or anonymous caller, or the right caller
    /// under the wrong PIN, keeps nothing alive.
    /// REVERT-VERIFIED: with `authorize_element_caller` returning `Ok(())` the
    /// foreign, anonymous and wrong-PIN heartbeats refresh the element; with
    /// only the `pin_id` comparison dropped, the wrong-PIN one does.
    #[test]
    fn a_heartbeat_is_bound_to_its_pin_and_its_caller_1873() {
        let mut ctx = PinContext::new();
        ctx.init(8);
        let mine = ctx.pin_create("imsi-owner-a-1873", named("Home")).unwrap();
        let theirs = ctx.pin_create("imsi-owner-b-1873", named("Home")).unwrap();
        let pe = ctx
            .element_register(
                &mine.pin_id,
                reg(PinElementType::Element, vec![], None)
                    .with_host_supi(Some("imsi-pine-1873".into())),
                None,
            )
            .unwrap();
        let stale = |ctx: &PinContext| {
            ctx.elements
                .write()
                .unwrap()
                .get_mut(&pe.element_id)
                .unwrap()
                .last_heartbeat = 0;
        };
        let alive = |ctx: &PinContext| ctx.element_find(&pe.element_id).unwrap().last_heartbeat > 0;
        stale(&ctx);
        for caller in [Some("imsi-owner-b-1873"), None, Some("")] {
            assert_eq!(
                ctx.element_heartbeat(&mine.pin_id, &pe.element_id, caller),
                Err(PinContextError::PemcRequiresOwner),
                "{caller:?}"
            );
        }
        assert_eq!(
            ctx.element_heartbeat(&theirs.pin_id, &pe.element_id, Some("imsi-pine-1873")),
            Err(PinContextError::NotFound),
            "the {{pinId}} path segment is honoured"
        );
        assert!(!alive(&ctx), "nothing refreshed it");
        // The element itself and the owner both may.
        ctx.element_heartbeat(&mine.pin_id, &pe.element_id, Some("imsi-pine-1873"))
            .unwrap();
        assert!(alive(&ctx));
        stale(&ctx);
        ctx.element_heartbeat(&mine.pin_id, &pe.element_id, Some("imsi-owner-a-1873"))
            .unwrap();
        assert!(alive(&ctx));
    }

    /// #1873: only the PEGC itself or its PIN's owner/PEMC sets its relay path.
    /// REVERT-VERIFIED: with the `authorize_element_caller` call removed from
    /// `element_set_relay` the foreign caller's relay path is stored.
    #[test]
    fn a_relay_path_is_set_by_the_owner_or_the_pegc_only_1873() {
        let mut ctx = PinContext::new();
        ctx.init(8);
        let pin = ctx.pin_create("imsi-owner-r-1873", named("Home")).unwrap();
        let gw = ctx
            .element_register(
                &pin.pin_id,
                reg(PinElementType::Gateway, vec!["relay".into()], None)
                    .with_host_supi(Some("imsi-gw-1873".into())),
                Some("imsi-owner-r-1873"),
            )
            .unwrap();
        for caller in [Some("imsi-other-1873"), None] {
            assert_eq!(
                ctx.element_set_relay(&gw.element_id, vec!["pe-evil".into()], caller),
                Err(PinContextError::PemcRequiresOwner)
            );
        }
        assert!(ctx
            .element_find(&gw.element_id)
            .unwrap()
            .relay_path
            .is_empty());
        ctx.element_set_relay(&gw.element_id, vec!["pe-up".into()], Some("imsi-gw-1873"))
            .unwrap();
        ctx.element_set_relay(
            &gw.element_id,
            vec!["pe-up2".into()],
            Some("imsi-owner-r-1873"),
        )
        .unwrap();
        assert_eq!(
            ctx.element_find(&gw.element_id).unwrap().relay_path,
            vec!["pe-up2".to_string()]
        );
    }

    #[test]
    fn test_relay_set_on_nonexistent_element() {
        let ctx = PinContext::new();
        let result = ctx.element_set_relay("nonexistent-id", vec![], Some("imsi-x"));
        assert_eq!(result.unwrap_err(), PinContextError::NotFound);
    }

    // ── PIN owner recorded and enforced (carried forward, PIND-06 semantics) ─
    #[test]
    fn test_pin_owner_recorded_and_enforced() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx
            .pin_create("imsi-real-owner", allowing("imsi-impostor"))
            .unwrap();
        // PIN's owner_supi is stored correctly.
        assert_eq!(pin.owner_supi, "imsi-real-owner");

        // Owner is granted the PEMC role.
        let owner_elem = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-real-owner".to_string()),
                ),
                Some("imsi-real-owner"),
            )
            .unwrap();
        assert_eq!(owner_elem.role, PinElementRole::Pemc);

        // A different caller requesting PEMC is downgraded to Regular (PIND-06).
        let other_elem = ctx
            .element_register(
                &pin.pin_id,
                reg(
                    PinElementType::ManagementEntity,
                    vec![],
                    Some("imsi-impostor".to_string()),
                ),
                Some("imsi-impostor"),
            )
            .unwrap();
        assert_eq!(other_elem.role, PinElementRole::Regular);
    }

    #[test]
    fn test_element_relay_path() {
        let mut ctx = PinContext::new();
        ctx.init(64);

        let pin = ctx
            .pin_create("imsi-001010000000001", named("Smart Home"))
            .unwrap();
        // Use Gateway type so relay is permitted (owner is authorized → PEGC).
        let elem = ctx
            .element_register(
                &pin.pin_id,
                reg(PinElementType::Gateway, vec!["sensor".to_string()], None),
                Some("imsi-001010000000001"),
            )
            .unwrap();

        assert!(ctx
            .element_set_relay(
                &elem.element_id,
                vec!["pe-gw".to_string()],
                Some("imsi-001010000000001")
            )
            .is_ok());
        let found = ctx.element_find(&elem.element_id).unwrap();
        assert_eq!(found.relay_path, vec!["pe-gw".to_string()]);
    }

    // ── PIND-00: serving paths never panic ──────────────────────────────────
    #[test]
    fn pins_by_owner_absent_owner_returns_empty() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        ctx.pin_create("imsi-known-owner", named("Home")).ok();

        // An unknown SUPI must yield an empty Vec, never panic.
        let owned = ctx.pins_by_owner("imsi-totally-unknown-999");
        assert!(
            owned.is_empty(),
            "unknown owner must return empty, no panic"
        );
    }

    #[test]
    fn element_discover_unknown_pin_returns_empty() {
        let ctx = PinContext::new();
        // No init, no PINs: discovery on an unknown PIN must not panic.
        let found = ctx.element_discover("pin-does-not-exist", Some("temperature"));
        assert!(found.is_empty());
    }

    #[test]
    fn pin_list_empty_when_no_pins() {
        let ctx = PinContext::new();
        assert!(ctx.pin_list().is_empty());
    }

    // ── PIND-03: create assigns mandatory expiry + heartbeat ────────────────
    #[test]
    fn pin_create_assigns_expiry_and_heartbeat() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        ctx.set_lifecycle_defaults(3600, 45);

        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();
        // Expiration is in the future; heartbeat equals the configured default.
        assert!(
            pin.expiration_time > now_epoch_secs(),
            "expiration_time must be in the future"
        );
        assert_eq!(pin.heartbeat_timer, 45);
    }

    // ── PIND-04: PIN delete authorization ───────────────────────────────────
    #[test]
    fn pin_delete_owner_allowed() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        let removed = ctx.pin_delete(&pin.pin_id, Some("imsi-owner-001"));
        assert!(removed.is_ok(), "owner must be allowed to delete");
        assert_eq!(ctx.pin_count(), 0);
    }

    #[test]
    fn pin_delete_non_owner_denied() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        let err = ctx.pin_delete(&pin.pin_id, Some("imsi-attacker-999"));
        assert_eq!(err.unwrap_err(), PinContextError::PemcRequiresOwner);
        // PIN must still exist after a denied delete.
        assert_eq!(ctx.pin_count(), 1);
    }

    #[test]
    fn pin_delete_absent_caller_denied() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();

        let err = ctx.pin_delete(&pin.pin_id, None);
        assert_eq!(err.unwrap_err(), PinContextError::PemcRequiresOwner);
        assert_eq!(ctx.pin_count(), 1);
    }

    #[test]
    fn pin_delete_not_found() {
        let ctx = PinContext::new();
        let err = ctx.pin_delete("pin-nope", Some("imsi-owner-001"));
        assert_eq!(err.unwrap_err(), PinContextError::NotFound);
    }

    #[test]
    fn pin_delete_registered_pemc_allowed() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();
        // Owner registers a PEMC hosted on a different SUPI.
        ctx.element_register(
            &pin.pin_id,
            reg(
                PinElementType::ManagementEntity,
                vec![],
                Some("imsi-pemc-host".to_string()),
            ),
            Some("imsi-owner-001"),
        )
        .unwrap();

        // The PEMC host (not the owner) may delete the PIN.
        let removed = ctx.pin_delete(&pin.pin_id, Some("imsi-pemc-host"));
        assert!(
            removed.is_ok(),
            "a registered PEMC must be allowed to delete"
        );
    }

    // ── PIND-04: element deregister authorization ───────────────────────────
    #[test]
    fn element_deregister_owner_allowed() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();
        let elem = ctx
            .element_register(
                &pin.pin_id,
                reg(PinElementType::Element, vec!["sensor".to_string()], None),
                None,
            )
            .unwrap();

        let removed = ctx.element_deregister(&elem.element_id, Some("imsi-owner-001"));
        assert!(removed.is_ok(), "owner may deregister an element");
        assert_eq!(ctx.element_count(), 0);
    }

    #[test]
    fn element_deregister_non_owner_denied() {
        let mut ctx = PinContext::new();
        ctx.init(64);
        let pin = ctx.pin_create("imsi-owner-001", named("Home")).unwrap();
        let elem = ctx
            .element_register(
                &pin.pin_id,
                reg(PinElementType::Element, vec!["sensor".to_string()], None),
                None,
            )
            .unwrap();

        let err = ctx.element_deregister(&elem.element_id, Some("imsi-attacker-999"));
        assert_eq!(err.unwrap_err(), PinContextError::PemcRequiresOwner);
        // Element must survive a denied deregister.
        assert_eq!(ctx.element_count(), 1);
    }

    #[test]
    fn element_deregister_not_found() {
        let ctx = PinContext::new();
        let err = ctx.element_deregister("pe-nope", Some("imsi-owner-001"));
        assert_eq!(err.unwrap_err(), PinContextError::NotFound);
    }
}
