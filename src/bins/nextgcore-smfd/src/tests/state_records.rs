use super::*;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

/// A state file of its own, removed at the end.
struct File(PathBuf);

impl File {
    fn new(tag: &str) -> Self {
        let name = format!("smf-3232-{tag}-{}", uuid::Uuid::new_v4());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.join("state.json"))
    }

    /// An SMF that starts with it.
    fn start(&self) -> SmfContext {
        let mut ctx = SmfContext::new();
        ctx.init(4096, 8192, 100);
        ctx.set_state_file(self.0.clone()).expect("it is read");
        ctx
    }

    fn refused(&self) -> String {
        let mut ctx = SmfContext::new();
        ctx.init(4, 8, 8);
        let refused = ctx.set_state_file(self.0.clone()).unwrap_err().to_string();
        assert!(!ctx.state_is_enabled());
        let _ = ctx.ipv4_pool.allocate();
        ctx.persist();
        refused
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.0).unwrap()
    }

    /// The operations of each line from the `from`th on.
    fn lines(&self, from: usize) -> Vec<Vec<Value>> {
        let text = self.text();
        let json = |line: &str| serde_json::from_str(line.split_once(' ').unwrap().1).unwrap();
        text.lines().skip(from).map(json).collect()
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

fn binding(n: u32) -> PolicyBinding {
    let mut b = PolicyBinding::snapshot_default();
    b.supi = format!("imsi-{n:015}");
    b.dnn = "internet".to_string();
    b.ue_ip = (0x0a2d_0100 + n).to_be_bytes();
    b
}

fn peer(ip: &str) -> Fars {
    let peer = FarPeer {
        ip: ip.parse().unwrap(),
        ip6: None,
        access: true,
        forwarding: true,
    };
    Fars::from([(2, peer)])
}

fn create(ctx: &SmfContext, n: u32) {
    let _change = ctx.change();
    let r = n.to_string();
    let seid = derive_cp_n4_seid(&r);
    ctx.policy_bindings
        .write()
        .unwrap()
        .insert(r.clone(), binding(n));
    ctx.pfcp_sessions.write().unwrap().insert(r.clone(), 7);
    ctx.upf_ul_endpoints
        .write()
        .unwrap()
        .insert(r, (n, [127, 0, 0, 1]));
    ctx.far_peers
        .write()
        .unwrap()
        .insert(seid, peer("127.0.0.2"));
    ctx.session_upfs
        .write()
        .unwrap()
        .insert(seid, "upf".to_string());
    ctx.ipv4_pool.reserve(Ipv4Addr::from(0x0a2d_0100 + n));
    ctx.persist();
}

fn update(ctx: &SmfContext, n: u32) {
    let mut bindings = ctx.policy_bindings.write().unwrap();
    bindings.get_mut(&n.to_string()).unwrap().five_qi = 7;
    drop(bindings);
    ctx.persist();
}

fn release(ctx: &SmfContext, n: u32) {
    let _change = ctx.change();
    let r = n.to_string();
    let seid = derive_cp_n4_seid(&r);
    ctx.policy_bindings.write().unwrap().remove(&r);
    ctx.pfcp_sessions.write().unwrap().remove(&r);
    ctx.upf_ul_endpoints.write().unwrap().remove(&r);
    ctx.far_peers.write().unwrap().remove(&seid);
    ctx.session_upfs.write().unwrap().remove(&seid);
    ctx.ipv4_pool.release(Ipv4Addr::from(0x0a2d_0100 + n));
    ctx.persist();
}

/// The state without what each start changes.
fn state(ctx: &SmfContext) -> Value {
    let mut state = ctx.state_for_test();
    state["bootEpoch"] = Value::Null;
    state
}

/// What one create, one update and one release write does not grow with the sessions. Each is
/// one line, with all of its records.
#[tokio::test]
async fn a_write_costs_what_its_change_is_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let of = |sessions: u32| {
        let file = File::new("cost");
        let ctx = file.start();
        let all = ctx.change();
        for n in 1000..1000 + sessions {
            create(&ctx, n);
        }
        drop(all);
        let from = file.lines(0).len();
        create(&ctx, 5000);
        update(&ctx, 5000);
        release(&ctx, 5000);
        let lines = file.lines(from);
        let kinds = |ops: &Vec<Value>| -> Vec<String> {
            let kinds = ops.iter().map(|op| op["t"].as_str().unwrap().to_string());
            kinds.collect()
        };
        let kinds: Vec<_> = lines.iter().map(kinds).collect();
        let bytes: Vec<usize> = file.text().lines().skip(from).map(str::len).collect();
        (kinds, bytes)
    };
    let (kinds, bytes) = of(1);
    let all = [
        kind::PFCP_SESSION,
        kind::BINDING,
        kind::UPLINK,
        kind::FAR_PEERS,
        kind::SESSION_UPF,
        kind::IPV4,
    ];
    assert_eq!(kinds, [&all[..], &[kind::BINDING], &all[..]]);
    assert_eq!(of(2000), (kinds, bytes));
}

/// A write that comes in the middle of a change waits for its end. What is asked for in it is
/// asked for once, then.
#[tokio::test]
async fn half_a_change_is_never_written_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("half");
    let ctx = file.start();
    let from = file.lines(0).len();
    let ended = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let change = ctx.change();
        ctx.pfcp_sessions
            .write()
            .unwrap()
            .insert("1".to_string(), 7);
        ctx.persist();
        let other = scope.spawn(|| {
            ctx.persist_now();
            ended.load(Ordering::SeqCst)
        });
        std::thread::sleep(Duration::from_millis(50));
        {
            let _inner = ctx.change();
            let mut bindings = ctx.policy_bindings.write().unwrap();
            bindings.insert("1".to_string(), binding(1));
            drop(bindings);
            ctx.persist();
        }
        assert_eq!(file.lines(from).len(), 0);
        ended.store(true, Ordering::SeqCst);
        drop(change);
        assert!(other.join().unwrap(), "it did not wait");
    });
    let lines = file.lines(from);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].len(), 2);
}

/// A crash can leave a part of the last line: that change is not there, not even half of it.
#[tokio::test]
async fn a_torn_line_is_no_change_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("torn");
    let ctx = file.start();
    create(&ctx, 1);
    let before = state(&ctx);
    let whole = file.text().len();
    create(&ctx, 2);
    let text = file.text();
    for cut in [whole + 1, (whole + text.len()) / 2, text.len() - 1] {
        std::fs::write(&file.0, &text[..cut]).unwrap();
        assert_eq!(state(&file.start()), before, "{cut}");
    }
}

/// Changes of one record by several tasks: a later line has a later value.
#[tokio::test]
async fn the_lines_are_in_the_order_of_the_changes_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("order");
    let ctx = file.start();
    let from = file.lines(0).len();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..50 {
                    let mut sessions = ctx.pfcp_sessions.write().unwrap();
                    let n = sessions.get("1").map_or(1, |n| n + 1);
                    sessions.insert("1".to_string(), n);
                    drop(sessions);
                    ctx.persist();
                }
            });
        }
    });
    let lines = file.lines(from);
    let values: Vec<u64> = lines
        .iter()
        .map(|ops| ops[0]["v"].as_u64().unwrap())
        .collect();
    assert!(values.is_sorted_by(|a, b| a < b), "{values:?}");
    assert_eq!(values.last(), Some(&400));
}

/// After any changes an SMF that starts with the file has the state of the one before. That
/// the file had it after each write, `Records::compare` checks.
#[tokio::test]
async fn the_next_smf_has_the_state_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("random");
    let mut ctx = file.start();
    let mut seed = 3232_u64;
    let mut any = |of: u32| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) as u32 % of
    };
    for step in 0..600 {
        let n = 1 + any(30);
        let there = ctx
            .pfcp_sessions
            .read()
            .unwrap()
            .contains_key(&n.to_string());
        let seid = derive_cp_n4_seid(&n.to_string());
        match any(7) {
            _ if !there => create(&ctx, n),
            0 | 1 => release(&ctx, n),
            2 => update(&ctx, n),
            3 => {
                let to = format!("127.0.0.{}", 1 + any(9));
                ctx.far_peers.write().unwrap().insert(seid, peer(&to));
            }
            4 => {
                let mut paths = ctx.failed_up_paths.write().unwrap();
                match paths.remove("upf|127.0.0.2") {
                    Some(_) => {}
                    None => drop(paths.insert("upf|127.0.0.2".to_string(), n.into())),
                }
            }
            5 => ctx
                .pfcp_sessions
                .write()
                .unwrap()
                .retain(|r, _| *r != n.to_string()),
            _ => {
                let mut bindings = ctx.policy_bindings.write().unwrap();
                bindings.change_each(|_, b| b.psi != 5, |_, b| b.psi = 5);
            }
        }
        if any(3) == 0 {
            ctx.persist();
        }
        if step % 100 == 99 {
            // Its addresses that no session has are taken by nobody.
            ctx.persist();
            let next = file.start();
            assert_eq!(
                state(&next)["policyBindings"],
                state(&ctx)["policyBindings"]
            );
            assert_eq!(state(&next), state(&ctx), "{step}");
            ctx = next;
        }
    }
}

/// A change of a field that no state file has writes nothing, and neither does a value that is
/// looked up to be changed and is not.
#[tokio::test]
async fn what_the_file_has_not_is_not_written_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("skipped");
    let ctx = file.start();
    create(&ctx, 1);
    let before = file.text();
    let change = |f: &dyn Fn(&mut PolicyBinding)| {
        let mut bindings = ctx.policy_bindings.write().unwrap();
        f(bindings.get_mut("1").unwrap());
        drop(bindings);
        ctx.persist();
        file.text() == before
    };
    assert!(change(&|_| {}));
    assert!(change(&|b| b.dl_data_pending = true));
    assert!(change(&|b| b.revalidation_timer += 1));
    assert!(change(&|b| b.serving_amf_writer += 1));
    // The GTP-U peer of a session in EPS.
    ctx.far_peers.write().unwrap().insert(5, peer("127.0.0.9"));
    ctx.persist();
    assert_eq!(file.text(), before);
    assert!(!change(&|b| b.psi = 9));
}

/// What was learnt under the SEID of a session in EPS is written when an SM context inherits
/// it, and not kept after that.
#[tokio::test]
async fn an_inherited_seid_brings_its_records_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("inherited");
    let ctx = file.start();
    ctx.far_peers.write().unwrap().insert(5, peer("127.0.0.9"));
    ctx.session_upfs
        .write()
        .unwrap()
        .insert(5, "upf".to_string());
    ctx.persist();
    ctx.cp_n4_seids.write().unwrap().insert("1".to_string(), 5);
    ctx.pfcp_sessions
        .write()
        .unwrap()
        .insert("1".to_string(), 7);
    ctx.persist();
    let next = file.start();
    assert_eq!(
        next.far_peers.read().unwrap().get(&5),
        Some(&peer("127.0.0.9"))
    );
    assert_eq!(next.session_upfs.read().unwrap()[&5], "upf");
    // It moves back to EPS.
    next.cp_n4_seids.write().unwrap().remove("1");
    next.pfcp_sessions.write().unwrap().remove("1");
    next.far_peers.write().unwrap().insert(5, peer("127.0.0.8"));
    next.persist();
    let last = file.start();
    assert_eq!(last.far_peers.read().unwrap().len(), 0);
    assert_eq!(last.session_upfs.read().unwrap().len(), 0);
}

/// A session in EPS has no record of its own in the state written whole. When the log cannot
/// be compacted, what it has is still known: a record under an inherited SEID that goes later
/// is taken out.
#[tokio::test]
async fn a_failed_compaction_forgets_no_inherited_seid_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("forgets");
    let ctx = file.start();
    let records = ctx.state.clone().unwrap();
    let peers = |seid: u64| {
        let _ = ctx
            .far_peers
            .write()
            .unwrap()
            .insert(seid, peer("127.0.0.9"));
    };
    peers(5);
    peers(6);
    ctx.cp_n4_seids.write().unwrap().insert("1".to_string(), 5);
    let of_peers = |line: &Vec<Value>| -> Vec<(String, bool)> {
        let ops = line.iter().filter(|op| op["t"] == kind::FAR_PEERS);
        ops.map(|op| (op["k"].as_str().unwrap().to_string(), op.get("v").is_some()))
            .collect()
    };
    let five = |there| vec![("5".to_string(), there)];
    assert_eq!(write(&records, &ctx, true), Ok(false));
    assert_eq!(of_peers(&file.lines(0).concat()), five(true));
    // The session leaves; its record is still there.
    ctx.cp_n4_seids.write().unwrap().remove("1");
    let beside = file.0.with_file_name(".state.json.compact.tmp");
    std::fs::create_dir(&beside).unwrap();
    write(&records, &ctx, true).unwrap();
    ctx.far_peers.write().unwrap().remove(&5);
    ctx.persist();
    assert_eq!(of_peers(file.lines(0).last().unwrap()), five(false));
}

/// Records under an inherited SEID come and go while the state is written: none stays in the
/// file. After each write the whole state is compared with what is in the file.
#[tokio::test]
async fn records_that_go_during_a_write_do_not_stay_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("races");
    let ctx = file.start();
    let over = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            for n in 0..3000u64 {
                let (seid, sm_ref) = (5 + n % 3, (n % 3).to_string());
                let peer = peer("127.0.0.9");
                ctx.far_peers.write().unwrap().insert(seid, peer);
                let upf = "upf".to_string();
                ctx.session_upfs.write().unwrap().insert(seid, upf);
                let seids = &ctx.cp_n4_seids;
                seids.write().unwrap().insert(sm_ref.clone(), seid);
                ctx.session_upfs.write().unwrap().remove(&seid);
                seids.write().unwrap().remove(&sm_ref);
                ctx.far_peers.write().unwrap().remove(&seid);
            }
            over.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        while !over.load(std::sync::atomic::Ordering::SeqCst) {
            ctx.persist();
        }
    });
    ctx.persist();
    let next = file.start();
    assert_eq!(next.far_peers.read().unwrap().len(), 0);
    assert_eq!(next.session_upfs.read().unwrap().len(), 0);
}

/// The records that are in no map of the context: addresses, resting prefixes, cleanups and
/// N4 deletions.
#[tokio::test]
async fn what_other_parts_keep_is_written_as_it_changes_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    crate::reconcile::clear_for_test();
    let file = File::new("others");
    let mut ctx = file.start();
    let subnets = serde_yaml::from_str::<Vec<crate::address_pools::SessionYaml>>(
        "[{subnet: '2001:db8:7::/61'}]",
    );
    let pools = crate::address_pools::parse(&subnets.unwrap(), true).unwrap();
    ctx.ipv6_pool = Ipv6Pools::new(&pools.1);
    let ctx = ctx;
    let from = file.lines(0).len();
    let cleanup = |psi| crate::reconcile::Cleanup::UecmDeregister {
        supi: "imsi-001010000003232".to_string(),
        psi,
    };
    let last = |ctx: &SmfContext| -> Vec<(String, bool)> {
        ctx.persist();
        let lines = file.lines(from);
        let ops = lines.last().unwrap().iter();
        let ops = ops.map(|op| (op["t"].as_str().unwrap().to_string(), op.get("v").is_some()));
        ops.collect()
    };
    let one = |kind: &str, there| vec![(kind.to_string(), there)];
    let address = ctx.ipv4_pool.allocate().unwrap();
    assert_eq!(last(&ctx), one(kind::IPV4, true));
    let prefix = ctx.ipv6_pool.allocate_for("internet", None).unwrap();
    assert!(ctx.ipv6_pool.release(prefix));
    assert_eq!(last(&ctx), one(kind::RESTING, true));
    // A session in EPS, which the next SMF deletes at the UPF.
    let (_, mut sess) = ctx.pdn_connection_add(b"3232", "internet", 6).unwrap();
    sess.upf_n4_seid = 7;
    ctx.sess_update(&sess);
    let upf = "192.0.2.7:8805".to_string();
    ctx.session_upfs
        .write()
        .unwrap()
        .insert(sess.smf_n4_seid, upf);
    let of_n4 = |there| (kind::N4_DELETION.to_string(), there);
    assert!(last(&ctx).contains(&of_n4(true)));
    ctx.sess_remove(sess.id).unwrap();
    assert!(last(&ctx).contains(&of_n4(false)));
    crate::reconcile::restore(vec![cleanup(5), cleanup(6)]);
    assert_eq!(last(&ctx).len(), 2);
    let both = crate::reconcile::snapshot();
    crate::reconcile::clear_for_test();
    crate::reconcile::restore(vec![cleanup(6)]);
    assert_eq!(last(&ctx), one(kind::CLEANUP, false));
    let count = file.lines(0).len();
    ctx.persist();
    assert_eq!(file.lines(0).len(), count, "nothing changed");
    crate::reconcile::clear_for_test();
    let next = file.start();
    let restored = crate::reconcile::snapshot();
    crate::reconcile::clear_for_test();
    assert_eq!(both, [cleanup(5), cleanup(6)]);
    assert_eq!(restored, [cleanup(6)]);
    assert!(next.ipv4_pool.allocated_addrs().contains(&address));
    next.ipv4_pool.release(address);
    next.persist();
    let addresses = file.start().ipv4_pool.allocated_addrs();
    assert!(!addresses.contains(&address));
}

/// A write that fails loses nothing of what is in memory: the next good one has everything.
#[tokio::test]
async fn after_a_failed_write_the_next_has_everything_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("failed");
    let ctx = file.start();
    create(&ctx, 1);
    let records = ctx.state.clone().unwrap();
    // The file is gone, so nothing can be appended; and no file can be made there.
    let dir = file.0.parent().unwrap().to_path_buf();
    let away = dir.with_extension("away");
    std::fs::rename(&dir, &away).unwrap();
    std::fs::write(&dir, "no directory").unwrap();
    create(&ctx, 2);
    assert!(lock(&records).behind);
    let failed = write(&records, &ctx, false);
    assert!(failed.is_err(), "{failed:?}");
    release(&ctx, 1);
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(&away, &dir).unwrap();
    assert_eq!(write(&records, &ctx, false), Ok(false));
    assert!(!lock(&records).behind);
    create(&ctx, 3);
    assert_eq!(state(&file.start()), state(&ctx));
}

/// A panic during a write, once the notes are taken: the next write has everything, as after
/// a write that failed. With a write of what changed, and with a compaction.
#[tokio::test]
async fn after_a_panic_in_a_write_the_next_has_everything_3232() {
    /// The context of a write that panics when it lets go of it.
    struct Panics<'a>(&'a SmfContext);
    impl Deref for Panics<'_> {
        type Target = SmfContext;
        fn deref(&self) -> &SmfContext {
            self.0
        }
    }
    impl Drop for Panics<'_> {
        fn drop(&mut self) {
            panic!("a panic of the test, in a write");
        }
    }
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    for whole in [false, true] {
        let file = File::new("panic");
        let ctx = file.start();
        create(&ctx, 1);
        let records = ctx.state.clone().unwrap();
        // Nobody asks for a write of it.
        ctx.pfcp_sessions
            .write()
            .unwrap()
            .insert("2".to_string(), 7);
        let from = file.lines(0).len();
        let panicking = || super::write(&records, Panics(&ctx), whole);
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(panicking));
        assert!(ended.is_err());
        assert_eq!(file.lines(from).len(), 0, "it wrote nothing");
        assert!(lock(&records).behind);

        update(&ctx, 1);
        assert!(!lock(&records).behind);
        assert_eq!(state(&file.start()), state(&ctx));
        // And then changes only.
        let from = file.lines(0).len();
        update(&ctx, 1);
        release(&ctx, 1);
        assert_eq!(file.lines(from).len(), 1);
    }
}

/// The log does not grow for ever: when it is due it is rewritten with what is there. When
/// that fails, the changes go on being appended, and it is not tried for each of them.
#[tokio::test]
async fn the_log_is_compacted_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("compacted");
    let ctx = file.start();
    let records = ctx.state.clone().unwrap();
    create(&ctx, 1);
    let grow = |n: u32| {
        let mut bindings = ctx.policy_bindings.write().unwrap();
        let b = bindings.get_mut("1").unwrap();
        b.easdf_reported_eas = vec![n.to_string().repeat(500_000)];
        drop(bindings);
        write(&records, &ctx, false).unwrap()
    };
    let first = (10..50).find(|n| grow(*n)).expect("due after 8 MB");
    let grown = file.text().len();
    assert!(grown > 8_000_000, "{grown} after {first}");
    // It cannot be written beside the log.
    let beside = file.0.with_file_name(".state.json.compact.tmp");
    std::fs::create_dir(&beside).unwrap();
    ctx.policy_bindings
        .write()
        .unwrap()
        .insert("2".to_string(), binding(2));
    let before = Instant::now();
    write(&records, &ctx, true).unwrap();
    let again = lock(&records).compact_at.expect("it is tried again");
    assert!(again >= before + RETRY, "not at once");
    assert!(file.text().len() >= grown);
    let much_later = Instant::now() + Duration::from_secs(3600);
    lock(&records).compact_at = Some(much_later);
    assert!(!grow(50));
    assert_eq!(
        file_for_test(&file.0).unwrap()["policyBindings"]["2"]["psi"],
        0
    );
    lock(&records).compact_at = Some(again);
    std::thread::sleep(RETRY);
    assert!(grow(51), "now it is due again");
    std::fs::remove_dir(&beside).unwrap();
    assert_eq!(write(&records, &ctx, true), Ok(false));
    let compacted = file.text().len();
    assert!(compacted < 1_100_000, "{compacted}");
    update(&ctx, 2);
    assert_eq!(state(&file.start()), state(&ctx));
}

/// A state file of a release before the log is read, and is a log from then on.
#[tokio::test]
async fn an_older_file_becomes_a_log_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    for version in [None, Some(1), Some(2)] {
        let file = File::new("older");
        let mut doc = serde_json::json!({
            "pfcpSessions": { "1": 7 },
            "policyBindings": { "1": binding(1) },
            "ipv4Allocations": ["10.45.1.1"],
            "bootEpoch": 4,
        });
        if let Some(version) = version {
            doc["version"] = version.into();
        }
        std::fs::write(&file.0, doc.to_string()).unwrap();
        let ctx = file.start();
        assert_eq!(ctx.boot_epoch.load(Ordering::SeqCst), 5);
        assert!(!file.text().starts_with('{'), "{version:?}");
        create(&ctx, 2);
        let legacy = version != Some(2);
        let seid = ctx.cp_n4_seids.read().unwrap().get("1").copied();
        assert_eq!(seid, legacy.then(|| legacy_cp_n4_seid("1")));
        let next = file.start();
        assert_eq!(state(&next), state(&ctx), "{version:?}");
        assert_eq!(next.boot_epoch.load(Ordering::SeqCst), 6);
    }
}

/// A file that cannot be read, or not in full, stops the start and is left as it is.
#[tokio::test]
async fn a_file_that_cannot_be_read_is_not_touched_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let file = File::new("damaged");
    let ctx = file.start();
    create(&ctx, 1);
    create(&ctx, 2);
    let good = file.text();
    let newer = {
        let path = file.0.with_extension("newer");
        let version = SmfContext::SNAPSHOT_VERSION + 1;
        let op = serde_json::json!({ "t": kind::VERSION, "k": "", "v": version });
        StateLog::open(&path).unwrap().0.compact(&[op]).unwrap();
        std::fs::read_to_string(path).unwrap()
    };
    let without_version: String = good.lines().skip(1).map(|l| format!("{l}\n")).collect();
    let cases = [
        (good.replacen("internet", "intranet", 1), "damaged"),
        (without_version, "no version"),
        (newer, "newer smfd"),
        ("{ \"version\": 2, ".to_string(), "not valid JSON"),
        (String::new(), "is empty"),
    ];
    for (text, why) in cases {
        std::fs::write(&file.0, &text).unwrap();
        let refused = file.refused();
        assert!(refused.contains(why), "{why}: {refused}");
        assert_eq!(file.text(), text, "{why}");
    }
}
