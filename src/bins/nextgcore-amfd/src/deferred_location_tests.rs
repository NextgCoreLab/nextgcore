use super::*;

fn body() -> Value {
    json!({
        "lcsLocation": "DEFERRED_LOCATION",
        "ldrType": "MOTION",
        "ldrReference": "0a1b",
        "hgmlcCallBackURI": "http://hgmlc/cb",
        "motionEventInfo": { "linearDistance": 5 },
    })
}

fn ue() -> AmfUe {
    let mut ue = AmfUe::default();
    ue.supi = Some("imsi-001010000338690".to_string());
    ue
}

/// #3265: the AMF sends to `locationNotificationUri`, so that one has to be usable. What the
/// LMF does with `hgmlcCallBackURI` is not for the AMF to say.
#[test]
#[ignore = "namf_server::callback_uri_tests runs it in production"]
fn a_location_in_clear_is_refused_in_production_3265() {
    let mut body = body();
    body["locationNotificationUri"] = json!("https://gmlc/x");
    assert!(status(&body).is_none());
    body["locationNotificationUri"] = json!("http://gmlc/x");
    let (status, problem) = status(&body).expect("refused");
    assert_eq!(status, 400);
    assert!(problem.contains("locationNotificationUri"), "{problem}");
}

fn status(body: &Value) -> Option<(u16, String)> {
    let refused = parse(&ue(), body).err()?;
    Some((refused.status, refused.http.content.unwrap_or_default()))
}

/// TS 29.518 Table 6.4.6.2.2-1: the members that a deferred request needs.
#[test]
fn a_deferred_request_is_checked() {
    assert!(is_deferred(&body()));
    assert!(!is_deferred(
        &json!({ "lcsLocation": "CURRENT_LOCATION", "ldrType": "MOTION" })
    ));
    assert!(status(&body()).is_none());
    for missing in [
        "ldrType",
        "ldrReference",
        "hgmlcCallBackURI",
        "motionEventInfo",
    ] {
        let mut body = body();
        body.as_object_mut().unwrap().remove(missing);
        let (status, problem) = status(&body).expect(missing);
        assert_eq!(status, 400, "{missing}");
        assert!(problem.contains("MANDATORY_IE_MISSING") && problem.contains(missing));
    }
    for (member, wrong) in [
        ("ldrType", json!("TELEPORTING")),
        ("ldrReference", json!("")),
        ("ldrReference", json!("0a".repeat(256))),
        ("hgmlcCallBackURI", json!("hgmlc")),
        ("locationNotificationUri", json!("ftp://gmlc/x")),
    ] {
        let mut body = body();
        body[member] = wrong;
        let (status, problem) = status(&body).expect(member);
        assert_eq!(status, 400, "{member}");
        assert!(problem.contains("MANDATORY_IE_INCORRECT"), "{problem}");
    }
    for (ldr_type, info) in [
        ("PERIODIC", "periodicEventInfo"),
        ("ENTERING_INTO_AREA", "areaEventInfo"),
        ("LEAVING_FROM_AREA", "areaEventInfo"),
        ("BEING_INSIDE_AREA", "areaEventInfo"),
    ] {
        let mut body = body();
        body["ldrType"] = json!(ldr_type);
        assert!(status(&body).is_some_and(|(_, p)| p.contains(info)));
        body[info] = json!({});
        assert!(status(&body).is_none(), "{ldr_type}");
    }
    let mut available = body();
    available["ldrType"] = json!(UE_AVAILABLE);
    available.as_object_mut().unwrap().remove("motionEventInfo");
    assert!(status(&available).is_none());
}

#[test]
fn pending_requests_are_counted_and_found_by_their_key() {
    let pending = Pending::default();
    let key = |n: usize| Key {
        reference: format!("{n:02x}"),
        hgmlc: "http://a".to_string(),
    };
    let first = pending.add("ue", key(0)).unwrap().expect("new");
    assert!(pending.add("ue", key(0)).unwrap().is_none(), "the same one");
    for n in 1..MAX_PENDING {
        assert!(pending.add("ue", key(n)).unwrap().is_some());
    }
    assert!(pending.add("ue", key(MAX_PENDING)).is_err());
    assert!(pending.add("other", key(0)).unwrap().is_some());
    let of_other_gmlc = Key {
        hgmlc: "http://b".to_string(),
        ..key(0)
    };
    assert!(pending.take("ue", |e| e.key == of_other_gmlc).is_none());

    // The first is cancelled and asked for again: its task does not take the new one.
    assert!(pending.take("ue", |e| e.key == key(0)).is_some());
    let second = pending.add("ue", key(0)).unwrap().expect("new again");
    assert!(!pending.holds("ue", &first) && pending.holds("ue", &second));
    assert!(!pending.end("ue", &first));
    assert!(pending.end("ue", &second) && !pending.end("ue", &second));
    let other = pending.map()["other"][0].changed.clone();
    assert!(pending.end("other", &other));
    assert!(!pending.map().contains_key("other"), "nothing is left");
}

/// A request whose UE has left ends, and does not stay for good.
#[tokio::test]
async fn a_request_whose_ue_is_gone_ends() {
    let request = parse(&ue(), &body()).ok().unwrap();
    let supi = request.supi.clone();
    let changed = with_pending(|p| p.add(&supi, request.key.clone()))
        .unwrap()
        .expect("new");
    let limits = Limits {
        unreachable: Duration::from_secs(60),
        gone: Duration::from_millis(50),
        look: Duration::from_millis(10),
    };
    let waited = wait_for_ue(&request, &changed, limits).await;
    assert!(matches!(waited, Waited::TooLong));
    let info = notified_pos_info(&request, None, &Outcome::NotActive);
    assert_eq!(info["locationEvent"], "CANCELLATION_OF_DEFERRED_LOCATION");
    assert_eq!(info["terminationCause"], "TERMINATION_BY_NETWORK");
    run(request, changed, limits).await;
    assert!(!cancel(&supi, "0a1b", "http://hgmlc/cb"), "it has ended");
}

#[test]
fn a_cancellation_fits_in_a_facility_ie_or_is_not_sent() {
    let len = |uri: usize| cancel_message(0, "0a", &"u".repeat(uri)).map(|m| m[3]);
    assert_eq!(len(10), Some(10 + 15));
    // From 128 octets on, a length takes two.
    let longest = (0..300).rev().find_map(|uri| len(uri).map(|l| (uri, l)));
    assert_eq!(longest, Some((237, 255)));
    assert_eq!(cancel_message(6, "0a", "u").unwrap()[0], 0x6B);
    let raw = cancel_message(0, "xyz", "u").unwrap();
    assert!(raw.windows(5).any(|w| w == [0x80, 3, b'x', b'y', b'z']));
}

#[test]
fn the_answer_of_a_ue_is_told_from_other_messages() {
    let answer = |octets: &[u8]| answer_of_ue(octets);
    let done = Some("acknowledged");
    assert_eq!(answer(&[0x8B, 0x2A, 0x1C, 5, 0xA2, 3, 2, 1, 1]), done);
    assert_eq!(
        answer(&[0xEB, 0xEA]),
        done,
        "the sequence bits do not count"
    );
    let error = [0x9B, 0x2A, 0x08, 2, 0xE0, 0x90, 0x1C, 8, 0xA3, 6];
    assert_eq!(answer(&error), Some("answered with an error"));
    assert_eq!(answer(&[0x8B, 0x2A, 0x1C, 8, 0xA4, 6]), Some("rejected"));
    assert_eq!(answer(&[0x8B, 0x2A, 0x08, 200]), done);
    // An MO-LR of the UE, a transaction of its own, and no message at all.
    assert_eq!(answer(&[0x0B, 0x3B, 0x1C, 5]), None);
    assert_eq!(answer(&[0x0B, 0x2A]), None);
    assert_eq!(answer(&[0x8B]), None);
}
