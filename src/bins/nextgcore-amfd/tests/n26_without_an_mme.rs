//! N26 needs an MME (#3837). The switch and the server are of the whole process, so this is a test
//! program of its own.

use nextgcore_amfd::n26_path::{enabled, n26_open, server, N26_ENV_VAR, N26_MME_ENV_VAR};

#[tokio::test]
async fn without_an_mme_the_ues_are_told_that_there_is_no_n26_3837() {
    let any = Some("127.0.0.1:0".parse().unwrap());
    std::env::set_var(N26_ENV_VAR, "1");
    // None at all, and only one that is no peer.
    for list in ["", "10.0.0.999"] {
        std::env::set_var(N26_MME_ENV_VAR, list);
        n26_open(any, 1).await.unwrap();
        assert!(!enabled(), "{list:?}");
        assert!(server().is_some(), "what comes is counted");
    }
    // A name that does not resolve is a configured MME.
    std::env::set_var(N26_MME_ENV_VAR, "mme.invalid");
    n26_open(any, 1).await.unwrap();
    assert!(enabled());
}
