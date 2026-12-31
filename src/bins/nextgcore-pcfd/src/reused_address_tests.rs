use super::*;
use serde_json::json;

fn session(id: u64) -> PcfSess {
    let mut sess = PcfSess::new(id, 1, 5);
    sess.smf_id = Some("smf-a".to_string());
    sess.dnn = Some("internet".to_string());
    sess.serving_network = Some(json!({ "mcc": "001", "mnc": "01" }));
    sess.set_ipv4addr("10.0.0.1");
    sess.set_ipv6prefix("2001:db8:1::/64");
    sess
}

fn change(of: &PcfSess, how: impl FnOnce(&mut PcfSess)) -> PcfSess {
    let mut sess = of.clone();
    how(&mut sess);
    sess
}

#[test]
fn an_address_is_reused_within_one_smf_and_network_4054() {
    let (old, new) = (session(1), session(2));
    assert_eq!(reused(&old, &new), (true, true));
    assert_eq!(reused(&old, &old), (false, false), "its own");
    let upper = change(&new, |s| s.dnn = Some("Internet".to_string()));
    assert_eq!(reused(&old, &upper), (true, true), "TS 23.003 §9A");

    let others: [fn(&mut PcfSess); 5] = [
        |s| s.smf_id = Some("smf-b".to_string()),
        |s| s.owner = Some("smf-a".to_string()),
        |s| s.dnn = Some("ims".to_string()),
        |s| s.s_nssai.sst = 7,
        |s| s.serving_network = Some(json!({ "mcc": "001", "mnc": "02" })),
    ];
    for (n, other) in others.into_iter().enumerate() {
        let other = change(&new, other);
        assert_eq!(reused(&old, &other), (false, false), "{n}");
    }
    let unknown: [fn(&mut PcfSess); 3] = [
        |s| s.smf_id = None,
        |s| s.dnn = None,
        |s| s.serving_network = None,
    ];
    for (n, unknown) in unknown.into_iter().enumerate() {
        let (old_too, new_too) = (change(&old, unknown), change(&new, unknown));
        assert_eq!(reused(&old_too, &new), (false, false), "{n}, the old");
        assert_eq!(reused(&old, &new_too), (false, false), "{n}, the new");
        assert_eq!(reused(&old_too, &new_too), (false, false), "{n}, both");
    }
}

#[test]
fn each_address_is_compared_with_its_own_kind_4054() {
    let (old, new) = (session(1), session(2));
    let east = change(&new, |s| s.ip_domain = Some("east".to_string()));
    assert_eq!(reused(&old, &east), (false, true), "another IP domain");
    let both = change(&old, |s| s.ip_domain = Some("east".to_string()));
    assert_eq!(reused(&both, &east), (true, true));
    let v4 = change(&new, |s| {
        s.set_ipv6prefix("2001:db8:2::/64");
    });
    assert_eq!(reused(&old, &v4), (true, false));

    let mut without = PcfSess::new(3, 1, 5);
    without.smf_id.clone_from(&old.smf_id);
    without.dnn.clone_from(&old.dnn);
    without.serving_network.clone_from(&old.serving_network);
    let another = change(&without, |s| s.id = 4);
    assert_eq!(reused(&without, &another), (false, false), "no address");
}

#[test]
fn the_ended_ones_are_forgotten_in_time_4054() {
    let _guard = crate::test_support::CONTEXT_GUARD
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let of = |id: u64, since: Instant| Remembered {
        since,
        supi: None,
        sess: session(id),
    };
    let now = Instant::now();
    let Some(before) = now.checked_sub(REMEMBERED_FOR + Duration::from_secs(1)) else {
        return;
    };
    let (gone, kept) = (of(1, before), of(2, now));
    let ids = [&gone, &kept].map(|e| e.sess.sm_policy_id.clone());
    remembered().clear();
    ENDED.lock().unwrap().extend([gone, kept]);
    assert_eq!(owner_of_ended(&ids[0]), None);
    assert_eq!(owner_of_ended(&ids[1]), Some(None));
    remembered().clear();
}
