//! The W3C Trace Context of a procedure (#2932): the requests an NF sends while it
//! serves a request carry the trace ID of that request, so that one procedure has one
//! trace ID over all the NFs it goes through.

use std::future::Future;

use crate::client::{new_span_id, new_trace_id};
use crate::message::SbiHttpMessage;

/// The header of W3C Trace Context §3.2.
pub const TRACEPARENT: &str = "traceparent";

tokio::task_local! {
    static CURRENT: Trace;
}

/// The trace that a piece of work belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trace {
    id: [u8; 16],
    sampled: bool,
}

/// The bytes of a field of `2 * N` lowercase hex digits that are not all zero.
fn id_field<const N: usize>(field: &str) -> Option<[u8; N]> {
    if field.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let mut id = [0u8; N];
    hex::decode_to_slice(field, &mut id).ok()?;
    (id != [0u8; N]).then_some(id)
}

impl Trace {
    /// A new trace.
    fn new() -> Self {
        Self {
            id: new_trace_id(),
            sampled: true,
        }
    }

    /// The trace of a `traceparent` value, `None` when the value is not valid
    /// (W3C Trace Context §3.2.2). A later version can have more fields.
    fn parse(value: &str) -> Option<Self> {
        let mut fields = value.trim().split('-');
        let version = fields.next()?;
        let id = id_field::<16>(fields.next()?)?;
        id_field::<8>(fields.next()?)?;
        let flags = fields.next()?;
        let mut byte = [0u8; 1];
        hex::decode_to_slice(version, &mut byte).ok()?;
        if byte[0] == 0xff || (byte[0] == 0 && fields.next().is_some()) {
            return None;
        }
        hex::decode_to_slice(flags, &mut byte).ok()?;
        Some(Self {
            id,
            sampled: byte[0] & 1 == 1,
        })
    }

    /// The trace `message` belongs to, a new one when it states none. A message with more
    /// than one `traceparent` states none (W3C Trace Context §3.2).
    pub(crate) fn of(message: &SbiHttpMessage) -> Self {
        message
            .get_header(TRACEPARENT)
            .and_then(|value| Self::parse(value))
            .unwrap_or_else(Self::new)
    }

    /// The trace of the work this task does, a new one when it does none.
    pub(crate) fn current_or_new() -> Self {
        CURRENT.try_with(|t| *t).unwrap_or_else(|_| Self::new())
    }

    /// The `traceparent` of a request of this trace, with a span ID of its own.
    pub(crate) fn traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            hex::encode(self.id),
            hex::encode(new_span_id()),
            u8::from(self.sampled)
        )
    }

    /// Run `f` as work of this trace.
    pub(crate) fn scope<F: Future>(self, f: F) -> impl Future<Output = F::Output> {
        CURRENT.scope(self, f)
    }
}

#[cfg(test)]
#[path = "trace_context_tests.rs"]
mod tests;
