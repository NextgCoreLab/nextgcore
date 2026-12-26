//! What a consumer is told when another NF failed the UDM (#3569).
//!
//! 503 is for an overload of the UDM itself: a consumer and an SCP send less to it then
//! (TS 29.500 §6.4.2.2). The UDM is none the worse for a UDR that fails.

use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::server::send_error;

/// The answer when `nf` did not do what the request needs. `answered` is the status of its
/// answer, `None` when it was not reached or did not answer in time.
pub(crate) fn failed(nf: &str, answered: Option<u16>) -> SbiResponse {
    // TS 29.500 Table 5.2.7.2-1, and §6.4.2.1 for the 429.
    let (status, title, what, cause) = match answered {
        None => (
            504,
            "Gateway Timeout",
            "was not reached",
            "TARGET_NF_NOT_REACHABLE",
        ),
        Some(429 | 500..=599) => (502, "Bad Gateway", "failed", "INBOUND_SERVER_ERROR"),
        Some(_) => (
            500,
            "Internal Server Error",
            "gave no usable answer",
            "SYSTEM_FAILURE",
        ),
    };
    send_error(status, title, &format!("The {nf} {what}"), Some(cause))
}

/// The answer to a read that the UDR answered with the error `status`: 400 and 404 are about
/// the request, the others are not.
pub(crate) fn of_a_read(status: u16) -> SbiResponse {
    match status {
        400 | 404 => SbiResponse::with_status(status),
        _ => failed("UDR", Some(status)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(response: &SbiResponse) -> (u16, String) {
        let body = response.http.content.as_deref().unwrap_or("{}");
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        (response.status, body["cause"].as_str().unwrap_or("").into())
    }

    #[test]
    fn a_failure_of_the_udr_is_no_overload_of_the_udm_3569() {
        for (answered, status, cause) in [
            (None, 504, "TARGET_NF_NOT_REACHABLE"),
            (Some(429), 502, "INBOUND_SERVER_ERROR"),
            (Some(500), 502, "INBOUND_SERVER_ERROR"),
            (Some(503), 502, "INBOUND_SERVER_ERROR"),
            (Some(504), 502, "INBOUND_SERVER_ERROR"),
            (Some(200), 500, "SYSTEM_FAILURE"),
            (Some(403), 500, "SYSTEM_FAILURE"),
        ] {
            let wanted = (status, cause.to_string());
            assert_eq!(told(&failed("UDR", answered)), wanted, "{answered:?}");
            if let Some(read) = answered {
                assert_eq!(told(&of_a_read(read)), wanted, "{read}");
            }
        }
        for status in [400, 404] {
            assert_eq!(told(&of_a_read(status)), (status, String::new()));
        }
    }
}
