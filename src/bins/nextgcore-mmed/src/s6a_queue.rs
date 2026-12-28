//! The S6a requests of the main loop (#3792).
//!
//! Each request to the HSS runs in a task of its own, and its answer comes back to the main loop.
//! So an HSS that is slow or silent holds only the UE that the request is for.
//!
//! An answer is used only for the UE, the request number ([`crate::context::MmeUe::s6a_request`])
//! and, in an attach, the S1 connection that asked. A new ATTACH REQUEST, another IMSI or a new
//! challenge has another number, so a vector is used once and an older one is never used after a
//! newer one was asked for.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::Semaphore;

use crate::context::MmeContext;
use crate::fd_path::{
    self, AiaMessage, DiameterError, DiameterResult, PendingS6aRequest, UlaMessage,
};

/// Requests that may be open at the HSS at the same time. One more fails at once.
pub const MAX_OPEN: usize = 1024;

/// Who asked.
#[derive(Debug, Clone, Copy)]
pub struct Asker {
    mme_ue_id: u64,
    number: u64,
    /// The S1 connection of the attach. `None`: the answer is good for any.
    enb_ue_id: Option<u64>,
}

impl Asker {
    fn has_its_connection(&self, ctx: &MmeContext) -> bool {
        let Some(enb_ue_id) = self.enb_ue_id else {
            return true;
        };
        let ue = ctx.mme_ue_find_by_id(self.mme_ue_id);
        ue.is_some_and(|ue| ue.enb_ue_id == enb_ue_id) && ctx.enb_ue_find_by_id(enb_ue_id).is_some()
    }
}

/// An answer of the HSS, or why there is none.
pub enum S6aAnswer {
    /// For an attach
    Authentication(Asker, DiameterResult<AiaMessage>),
    /// For an attach
    UpdateLocation(Asker, DiameterResult<UlaMessage>),
    /// For a UE that moved here from 5GS
    MovedUpdateLocation(Asker, DiameterResult<UlaMessage>),
}

/// What the main loop has to do for S6a.
pub enum S6aWork {
    /// Send this request.
    Request(PendingS6aRequest),
    /// Go on with this answer.
    Answer(S6aAnswer),
}

/// The main loop's end of the S6a requests.
pub struct S6aQueue {
    requests: UnboundedReceiver<PendingS6aRequest>,
    answers: UnboundedReceiver<S6aAnswer>,
    answered: UnboundedSender<S6aAnswer>,
    open: Arc<Semaphore>,
}

impl S6aQueue {
    /// At most `max_open` of the `requests` are open at the HSS.
    pub fn new(requests: UnboundedReceiver<PendingS6aRequest>, max_open: usize) -> Self {
        let (answered, answers) = unbounded_channel();
        Self {
            requests,
            answers,
            answered,
            open: Arc::new(Semaphore::new(max_open)),
        }
    }

    /// Wait for work. Cancel-safe: nothing is lost when the future is dropped.
    pub async fn next(&mut self) -> S6aWork {
        tokio::select! {
            Some(request) = self.requests.recv() => S6aWork::Request(request),
            Some(answer) = self.answers.recv() => S6aWork::Answer(answer),
            else => std::future::pending().await,
        }
    }

    /// Do `first` and whatever else is there, without waiting.
    pub fn run(&mut self, ctx: &'static MmeContext, first: Option<S6aWork>) {
        if let Some(work) = first {
            self.handle(ctx, work);
        }
        while let Ok(request) = self.requests.try_recv() {
            self.handle(ctx, S6aWork::Request(request));
        }
        while let Ok(answer) = self.answers.try_recv() {
            self.handle(ctx, S6aWork::Answer(answer));
        }
    }

    fn handle(&self, ctx: &'static MmeContext, work: S6aWork) {
        match work {
            S6aWork::Request(request) => self.send(ctx, request),
            S6aWork::Answer(answer) => take(ctx, answer),
        }
    }

    fn send(&self, ctx: &'static MmeContext, request: PendingS6aRequest) {
        match request {
            PendingS6aRequest::AuthenticationInformation {
                mme_ue_id,
                number,
                enb_ue_id,
            } => {
                let Some(ue) = fd_path::authentication_due(ctx, mme_ue_id, number) else {
                    return;
                };
                let asker = Asker {
                    mme_ue_id,
                    number,
                    enb_ue_id: Some(enb_ue_id),
                };
                // A synch failure (#45) stores the AUTS that the HSS needs (TS 33.401 §6.1.1).
                let exchange =
                    async move { fd_path::mme_s6a_send_air(&ue, ue.resync_auts.as_ref()).await };
                self.ask(asker, exchange, S6aAnswer::Authentication);
            }
            PendingS6aRequest::UpdateLocation {
                mme_ue_id,
                number,
                enb_ue_id,
                initial_attach,
            } => {
                let Some(ue) = fd_path::update_location_due(ctx, mme_ue_id, number) else {
                    return;
                };
                let asker = Asker {
                    mme_ue_id,
                    number,
                    enb_ue_id: Some(enb_ue_id),
                };
                let exchange = async move { fd_path::mme_s6a_send_ulr(&ue, initial_attach).await };
                self.ask(asker, exchange, S6aAnswer::UpdateLocation);
            }
            PendingS6aRequest::MovedUpdateLocation { mme_ue_id, number } => {
                let ue = fd_path::ue_that_asked(ctx, mme_ue_id, number);
                let asker = Asker {
                    mme_ue_id,
                    number,
                    enb_ue_id: None,
                };
                let exchange = async move {
                    let ue = ue.ok_or(DiameterError::BuildFailed)?;
                    fd_path::mme_s6a_send_ulr(&ue, false).await
                };
                self.ask(asker, exchange, S6aAnswer::MovedUpdateLocation);
            }
        }
    }

    /// Run `exchange` in a task of its own.
    fn ask<T: Send + 'static>(
        &self,
        asker: Asker,
        exchange: impl Future<Output = DiameterResult<T>> + Send + 'static,
        answer: fn(Asker, DiameterResult<T>) -> S6aAnswer,
    ) {
        let answered = self.answered.clone();
        let Ok(permit) = self.open.clone().try_acquire_owned() else {
            log::warn!(
                "UE {}: S6a request not sent: too many wait for the HSS",
                asker.mme_ue_id
            );
            let _ = answered.send(answer(asker, Err(DiameterError::SendFailed)));
            return;
        };
        tokio::spawn(async move {
            let result = exchange.await;
            drop(permit);
            let _ = answered.send(answer(asker, result));
        });
    }
}

/// Go on with the procedure that asked.
fn take(ctx: &MmeContext, answer: S6aAnswer) {
    let (S6aAnswer::Authentication(asker, _)
    | S6aAnswer::UpdateLocation(asker, _)
    | S6aAnswer::MovedUpdateLocation(asker, _)) = &answer;
    if !asker.has_its_connection(ctx) {
        log::info!(
            "UE {}: S6a answer not used: the S1 connection of the attach is gone",
            asker.mme_ue_id
        );
        return;
    }
    match answer {
        S6aAnswer::Authentication(asker, aia) => {
            fd_path::on_authentication_information_answer(ctx, asker.mme_ue_id, asker.number, aia)
        }
        S6aAnswer::UpdateLocation(asker, ula) => {
            fd_path::on_update_location_answer(ctx, asker.mme_ue_id, asker.number, ula)
        }
        S6aAnswer::MovedUpdateLocation(asker, ula) => {
            crate::moved_subscription::on_answer(ctx, asker.mme_ue_id, asker.number, ula)
        }
    }
}

#[cfg(test)]
#[path = "s6a_queue_tests.rs"]
mod tests;
