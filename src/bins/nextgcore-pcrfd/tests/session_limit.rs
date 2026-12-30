//! #3849: `--max-sess` is the most Gx sessions at a time.
//!
//! In a process of its own, as the limit and the sessions are process-wide.

use nextgcore_diameter::avp::{Avp, AvpData};
use nextgcore_diameter::common::avp_code;
use nextgcore_diameter::gx::{create_ccr, CcRequestType};
use nextgcore_diameter::message::DiameterMessage;
use nextgcore_pcrfd::fd_path::pcrf_diam_stats;
use nextgcore_pcrfd::gx_path::handle_ccr;
use nextgcore_pcrfd::{pcrf_context_init, pcrf_self, LocalIdentity, PcrfContext};

/// The CCA for a CCR, after both went over the wire.
fn answer(sid: &str, kind: CcRequestType, destination_host: Option<&str>) -> DiameterMessage {
    let mut ccr = create_ccr(
        sid,
        "pgw.localdomain",
        "localdomain",
        "localdomain",
        kind,
        0,
    );
    if let Some(host) = destination_host {
        ccr.add_avp(Avp::mandatory(
            avp_code::DESTINATION_HOST,
            AvpData::DiameterIdentity(host.to_string()),
        ));
    }
    let wire = |msg: &DiameterMessage| {
        DiameterMessage::decode(&mut msg.encode().freeze()).expect("decode")
    };
    let local = LocalIdentity {
        host: "pcrf.localdomain".to_string(),
        realm: "localdomain".to_string(),
    };
    let (cca, aborted) = handle_ccr(&wire(&ccr), &local);
    assert!(aborted.is_empty());
    wire(&cca)
}

#[test]
fn a_session_above_the_limit_is_refused_until_one_ends_3849() {
    use CcRequestType::{InitialRequest, TerminationRequest, UpdateRequest};
    pcrf_context_init(2);
    let result = |sid, kind, host| {
        let cca = answer(sid, kind, host);
        assert_eq!(cca.session_id(), Some(sid));
        (cca.result_code(), cca.header.is_error())
    };
    let ok = (Some(2001), false);
    assert_eq!(result("a", InitialRequest, None), ok);
    assert_eq!(result("b", InitialRequest, None), ok);

    // RFC 6733 §7.1.3: DIAMETER_TOO_BUSY, with the E bit, only when the request names
    // the server; else DIAMETER_UNABLE_TO_COMPLY.
    assert_eq!(result("c", InitialRequest, None), (Some(5012), false));
    let named = Some("pcrf.localdomain");
    assert_eq!(result("c", InitialRequest, named), (Some(3004), true));
    let stats = pcrf_diam_stats();
    assert!(
        stats.summary().contains("OVER_LIMIT=2 "),
        "{}",
        stats.summary()
    );
    assert_eq!(
        result("c", UpdateRequest, None),
        (Some(5002), false),
        "no session"
    );

    // The sessions that are there go on, also when the CCR-I is repeated.
    assert_eq!(result("a", InitialRequest, None), ok);
    assert_eq!(result("b", UpdateRequest, None), ok);

    assert_eq!(result("a", TerminationRequest, None), ok);
    assert_eq!(result("c", InitialRequest, None), ok);
    assert_eq!(result("a", InitialRequest, None).0, Some(5012));
    assert_eq!(pcrf_self().read().unwrap().gx_session_count(), 2);
}

/// Without `--max-sess` there is no limit, as before.
#[test]
fn without_the_flag_there_is_no_limit_3849() {
    let mut ctx = PcrfContext::new();
    ctx.init(0);
    for n in 0..3000 {
        assert!(ctx.gx_session_add(&n.to_string()).is_some());
    }
    assert_eq!(ctx.gx_session_count(), 3000);
}
