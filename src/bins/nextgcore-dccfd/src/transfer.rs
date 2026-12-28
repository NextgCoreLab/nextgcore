//! `Ndccf_DataManagement_Transfer` (TS 29.574 clause 4.2.2.6, #3321): another DCCF hands the
//! data subscription of a consumer to this one. This DCCF does not hand over its own.
//!
//! The request does not name the consumer. So a transferred subscription has no owner at
//! first: it belongs to the first NF that uses its URI, which only the source DCCF and the
//! consumer get. Its ID is random and in no log line. That NF needs a verified access token
//! and must not be a DCCF. Until then the source DCCF can delete the subscription, for the
//! case that it cannot tell the consumer.

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::types::NfType;
use serde_json::json;

use crate::context::DccfSubscription;
use crate::coordination;
use crate::data_mgmt::Collection;

/// `POST /transfer-data-sub`: create the subscription of the consumer of another DCCF.
pub async fn handle_transfer(req: &SbiRequest) -> SbiResponse {
    let operation = "DataManagement transfer";
    let source = match owner_binding::owner_for_new_resource(req, operation) {
        Ok(source) => source,
        Err(refused) => return *refused,
    };
    if let Some(refused) = owner_binding::nf_type_refusal(req, NfType::Dccf, operation).await {
        return refused;
    }
    let sub = match crate::parse_subsc(Collection::Data, req) {
        Ok(sub) => sub,
        Err(refused) => return *refused,
    };
    // One that goes on here has started already, but must not be over.
    if let Err(refused) = crate::check_window(&sub, Some(&sub)) {
        return *refused;
    }
    let Some(api_root) = coordination::own_api_root() else {
        return coordination::Refusal::Disabled.response();
    };
    let holder = crate::Holder {
        owner: None,
        transferred_by: source,
    };
    let (stored, reports) = match crate::create_subscription(req, sub, holder).await {
        Ok(created) => created,
        Err(refused) => return *refused,
    };
    let path = Collection::Data.path();
    let mut answer = json!({"newSubscriptionUri": format!("{api_root}{path}/{}", stored.id)});
    if let Some(features) = stored.resource.to_json().get("suppFeat") {
        answer["suppFeat"] = features.clone();
    }
    // The answer has no place for the first reports, and is not for the consumer.
    let data = stored.resource.reports_as_data(reports);
    if let Some(data) = data.filter(|_| stored.resource.wants_data_of(crate::epoch_now())) {
        let notif = stored.resource.notification(&crate::rfc3339_now(), data);
        crate::send_to_consumer(stored, notif);
    }
    SbiResponse::ok()
        .with_json_body(&answer)
        .unwrap_or_else(|_| SbiResponse::ok())
}

/// The owner of `existing` when what `req` asks is done, or the refusal of its sender.
pub async fn owner_after(
    existing: &DccfSubscription,
    req: &SbiRequest,
    operation: &str,
) -> Result<Option<String>, Box<SbiResponse>> {
    if existing.transferred_by.is_none() {
        let owner = existing.owner.as_deref();
        return match owner_binding::refuse_non_owner(owner, req, operation) {
            Some(refused) => Err(Box::new(refused)),
            None => Ok(existing.owner.clone()),
        };
    }
    // Not a DCCF, so not the one that transferred it either.
    match owner_binding::verified_as_other_than(req, NfType::Dccf).await {
        Ok(id) => Ok(Some(id)),
        Err(why) => {
            log::debug!("{operation} refused: {why}");
            Err(Box::new(not_the_consumer(operation)))
        }
    }
}

/// Whether `req` is of the DCCF that transferred `existing`, and the consumer has not used it.
pub fn may_withdraw(existing: &DccfSubscription, req: &SbiRequest) -> bool {
    let source = existing.transferred_by.as_deref();
    source.is_some_and(|s| owner_binding::non_owner_refusal(Some(s), req).is_none())
}

/// The answer to an NF that a transferred subscription does not belong to.
pub fn not_the_consumer(operation: &str) -> SbiResponse {
    let why = format!("{operation}: the subscription is not the requester's");
    nextgcore_sbi::server::send_forbidden(&why, None)
}
