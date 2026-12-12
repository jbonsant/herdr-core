#![cfg(unix)]
mod common;

use common::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn ctrl(s: &Session, args: Value) -> Value {
    s.connect().call(7, "terminal.control", args)
}

fn ok(s: &Session, args: Value) -> Value {
    let r = ctrl(s, args);
    assert!(r["result"].is_object(), "{r}");
    r["result"].clone()
}
fn view(s: &Session) -> Value {
    ok(s, json!({"op":"inspect","terminal":"t1"}))
}
fn key() -> String {
    "a".repeat(64)
}
fn receiver() -> String {
    "b".repeat(64)
}
fn context() -> String {
    "c".repeat(64)
}
fn guard(s: &Session, with_receiver: bool) {
    let mut p = json!({"op":"enroll","terminal":"t1","if_state":view(s)["state"],"request_id":"enroll-01","key":key()});
    if with_receiver {
        p["receiver_hash"] = json!(format!("{:x}", Sha256::digest(receiver())));
    }
    assert_eq!(ok(s, p)["mode"], "human");
}
fn grant(s: &Session) -> Value {
    ok(
        s,
        json!({"op":"resume","terminal":"t1","if_state":view(s)["state"],"request_id":"resume-01","key":key(),"context":context()}),
    )
}
fn pause(s: &Session) -> Value {
    ok(s, json!({"op":"pause","terminal":"t1","if_state":view(s)["state"],"request_id":"takeover-01"}))
}
fn offer(s: &Session) -> Value {
    json!({"terminal":"t1","op":"offer","if_state":view(s)["state"],"request_id":"offer-001","key":key(),
        "kind":"prompt","turn":"turn-A","context":context(),"text":"private message\nsecond line",
        "expires_ms":herdr_core::runtime::now_ms()+30000})
}
fn take(s: &Session) -> Value {
    json!({"terminal":"t1","op":"take","if_state":view(s)["state"],"request_id":"claim-001","key":receiver(),
        "target":"offer-001","turn":"turn-A","context":context()})
}
fn fixture() -> Session {
    let s = Session::new();
    run(&s, &["sh", "-c", &script(&s, "r state=idle; w block; r state=blocked; w done")]);
    wait_until("ready", || get(&s, "t1")["status"]["state"] == "idle");
    s
}
#[test]
fn cancellation_and_replay_do_not_issue() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    let p = offer(&s);
    assert_eq!(ok(&s, p.clone())["receipt"]["outcome"], "pending");
    let mut changed = p.clone();
    changed["text"] = json!("different");
    assert_eq!(ctrl(&s, changed)["error"]["data"]["kind"], "conflict");
    let cancel = json!({"terminal":"t1","op":"cancel","request_id":"cancel-001","target":"offer-001","key":key(),"if_state":view(&s)["state"]});
    assert_eq!(ok(&s, cancel)["receipt"]["outcome"], "cancelled");
    assert_eq!(ok(&s, p)["receipt"]["outcome"], "cancelled");
    assert!(ctrl(&s, take(&s))["error"].is_object());
    assert_eq!(pause(&s)["mode"], "human");
}
#[test]
fn pause_after_issue_requires_completion_even_across_restart() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    let p = offer(&s);
    ok(&s, p.clone());
    let claim = take(&s);
    assert_eq!(ok(&s, claim.clone())["delivery"]["text"], p["text"]);
    assert!(ok(&s, claim.clone())["delivery"].is_null());
    assert_eq!(pause(&s)["mode"], "draining");
    let pid = get(&s, "t1")["pid"].clone();
    s.json(&["server", "restart"]);
    assert_eq!(get(&s, "t1")["pid"], pid);
    assert_eq!(view(&s)["mode"], "draining");
    assert!(ok(&s, claim)["delivery"].is_null());
    let done = json!({"terminal":"t1","op":"finish","if_state":view(&s)["state"],"request_id":"finish-001",
        "target":"offer-001","key":receiver(),"outcome":"accepted","proof":"d".repeat(64)});
    assert_eq!(ok(&s, done)["mode"], "human");
    assert_eq!(ok(&s, p)["receipt"]["outcome"], "accepted");
    assert_eq!(get(&s, "t1")["pid"], pid);
}
#[test]
fn blocked_or_wrong_receiver_cannot_claim() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    ok(&s, offer(&s));
    let mut wrong = take(&s);
    wrong["key"] = json!(key());
    assert!(ctrl(&s, wrong)["error"].is_object());
    touch(&s, "block");
    wait_until("blocked", || get(&s, "t1")["status"]["state"] == "blocked");
    assert!(ctrl(&s, take(&s))["error"].is_object());
    assert_eq!(pause(&s)["mode"], "human");
}

#[test]
fn successful_operation_needs_fresh_context_and_does_not_transfer_authority() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    ok(&s, offer(&s));
    ok(&s, take(&s));
    let done = json!({"terminal":"t1","op":"finish","if_state":view(&s)["state"],"request_id":"finish-001",
        "target":"offer-001","key":receiver(),"outcome":"accepted","proof":"d".repeat(64)});
    let r = ok(&s, done);
    assert_eq!(r["mode"], "controller");
    assert_eq!(r["needs_context"], true);
    let mut next = offer(&s);
    next["request_id"] = json!("offer-002");
    assert!(ctrl(&s, next.clone())["error"].is_object());
    let r = ok(
        &s,
        json!({"op":"resume","terminal":"t1","if_state":view(&s)["state"],"request_id":"resume-02","key":key(),"context":"e".repeat(64)}),
    );
    assert_eq!(r["mode"], "controller");
    next["if_state"] = r["state"].clone();
    next["context"] = json!("e".repeat(64));
    assert_eq!(ok(&s, next)["receipt"]["outcome"], "pending");
    assert_eq!(pause(&s)["mode"], "human");
}

#[test]
fn protected_from_creation_without_secrets_or_a_receiver() {
    let s = Session::new();
    s.json(&["server", "start"]);
    let run = json!({"run":{"argv":["sleep","60"],"no_parent":true,"no_notify":true},"key":key()});
    let r = s.connect().call(1, "terminal.run_protected", run);
    assert_eq!(r["result"]["address"], "t1", "{r}");
    let duplicate = json!({"run":{"argv":["sleep","60"],"no_parent":true},"key":key()});
    assert_eq!(s.connect().call(1, "terminal.run_protected", duplicate)["error"]["data"]["kind"], "conflict");
    assert!(!r.to_string().contains(&key()));
    assert_eq!(view(&s)["mode"], "human");
    let r = s.connect().call(1, "terminal.send", json!({"terminal":"t1","text":"unsafe","force":true}));
    assert_eq!(r["error"]["data"]["kind"], "input_restricted");
    assert_eq!(grant(&s)["receiver_configured"], false);
    ok(&s, offer(&s));
    assert!(ctrl(&s, take(&s))["error"].is_object());
    assert_eq!(pause(&s)["mode"], "human");
}

#[test]
fn refused_replays_cannot_rearm_or_cross_authority_boundaries() {
    let s = fixture();
    guard(&s, true);
    let before = view(&s);
    let resume = json!({"op":"resume","terminal":"t1","if_state":before["state"],"request_id":"resume-01","key":key(),"context":context()});
    let mut bad = resume.clone();
    bad["key"] = json!(receiver());
    assert!(ctrl(&s, bad)["error"].is_object());
    ok(&s, resume.clone());
    let p = offer(&s);
    ok(&s, p.clone());
    let claim = take(&s);
    pause(&s);
    assert_eq!(ok(&s, resume)["mode"], "human");
    assert_eq!(ok(&s, p)["receipt"]["outcome"], "cancelled");
    assert!(ctrl(&s, claim)["error"].is_object());
}

#[test]
fn typed_interrupt_is_one_shot_and_never_a_terminal_key() {
    let s = Session::new();
    let body = format!("stty raw -echo; r state=working; exec dd bs=1 of='{}/keys' 2>/dev/null", s.root.display());
    run(&s, &["sh", "-c", &script(&s, &body)]);
    wait_until("working", || get(&s, "t1")["status"]["state"] == "working");
    guard(&s, true);
    grant(&s);
    let mut p = offer(&s);
    p["kind"] = json!("interrupt");
    p["text"] = Value::Null;
    assert!(ctrl(&s, p.clone())["error"].is_object());
    p["intent"] = json!("f".repeat(64));
    ok(&s, p);
    let mut wrong = take(&s);
    wrong["turn"] = json!("turn-B");
    assert!(ctrl(&s, wrong)["error"].is_object());
    let claim = take(&s);
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8).map(|_| scope.spawn(|| ok(&s, claim.clone()))).collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|r| r["delivery"]["kind"] == "interrupt").count(), 1);
    assert!(results.iter().any(|r| r["delivery"]["intent"] == "f".repeat(64)));
    assert_eq!(get(&s, "t1")["status"]["state"], "working");
    assert!(std::fs::read(s.root.join("keys")).unwrap().is_empty());
    assert_eq!(pause(&s)["mode"], "draining");
    let mut end = json!({"terminal":"t1","op":"finish","key":receiver(),"request_id":"finish-01","target":"offer-001",
        "if_state":view(&s)["state"],"proof":"d".repeat(64),"outcome":"accepted"});
    assert!(ctrl(&s, end.clone())["error"].is_object());
    assert_eq!(view(&s)["mode"], "draining");
    end["outcome"] = json!("refused");
    assert_eq!(ok(&s, end)["mode"], "human");
}

#[test]
fn a_pending_payload_is_never_on_disk_and_cannot_survive_restart() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    let p = offer(&s);
    ok(&s, p.clone());
    let data = std::fs::read_to_string(s.root.join("state/herdr-core/test/terminals.json")).unwrap();
    for value in ["private message", &key(), &receiver()] {
        assert!(!data.contains(value));
    }
    let claim = take(&s);
    s.json(&["server", "restart"]);
    assert_eq!(view(&s)["mode"], "human");
    assert_eq!(ok(&s, p)["receipt"]["outcome"], "cancelled");
    assert!(ctrl(&s, claim)["error"].is_object());
}

#[test]
fn in_flight_evidence_survives_program_exit_and_explicit_remove_until_reconciled() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    let p = offer(&s);
    ok(&s, p);
    ok(&s, take(&s));
    touch(&s, "block");
    touch(&s, "done");
    wait_until("exited", || get(&s, "t1")["state"] == "finished");
    assert_eq!(view(&s)["mode"], "draining");
    assert_eq!(s.err(&["rm", "t1"]).1["error"]["kind"], "input_restricted");
    let done = json!({"terminal":"t1","op":"reconcile","if_state":view(&s)["state"],"request_id":"proof-001",
        "target":"offer-001","key":key(),"outcome":"refused","proof":"d".repeat(64)});
    assert_eq!(ok(&s, done)["mode"], "human");
    assert_eq!(view(&s)["active"], Value::Null);
    s.json(&["rm", "t1"]);
}

#[test]
fn expiry_replay_is_a_tombstone() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    let mut p = offer(&s);
    p["expires_ms"] = json!(herdr_core::runtime::now_ms() + 300);
    assert_eq!(ok(&s, p.clone())["receipt"]["outcome"], "pending");
    let claim = take(&s);
    std::thread::sleep(std::time::Duration::from_millis(310));
    assert!(ctrl(&s, claim)["error"].is_object());
    assert_eq!(ok(&s, p)["receipt"]["outcome"], "expired");
}

#[test]
fn pending_cancellation_can_arrive_before_the_offer() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    let mut delayed = offer(&s);
    let c = json!({"terminal":"t1","op":"cancel","request_id":"cancel-001","target":"offer-001","key":key(),"if_state":delayed["if_state"]});
    assert_eq!(ok(&s, c)["receipt"]["outcome"], "cancelled");
    delayed["if_state"] = view(&s)["state"].clone();
    assert!(ctrl(&s, delayed)["error"].is_object());
    assert_eq!(ok(&s, json!({"terminal":"t1","op":"inspect","target":"offer-001"}))["receipt"]["outcome"], "cancelled");
}

#[test]
fn takeover_stamp_survives_progress_and_claim_but_never_another_grant() {
    let s = fixture();
    guard(&s, true);
    let auth = grant(&s)["authority"].clone();
    ok(&s, offer(&s));
    ok(&s, take(&s));
    let p = json!({"terminal":"t1","op":"pause","if_state":auth,"request_id":"human-001"});
    assert_eq!(ok(&s, p)["mode"], "draining");
    let done = json!({"terminal":"t1","op":"finish","if_state":view(&s)["state"],"request_id":"finish-001",
        "target":"offer-001","key":receiver(),"outcome":"refused","proof":"d".repeat(64)});
    assert_eq!(ok(&s, done)["mode"], "human");
    ok(
        &s,
        json!({"op":"resume","terminal":"t1","if_state":view(&s)["state"],"request_id":"resume-02","key":key(),"context":"e".repeat(64)}),
    );
    let old = json!({"terminal":"t1","op":"pause","if_state":auth,"request_id":"human-002"});
    assert!(ctrl(&s, old)["error"].is_object());
    assert_eq!(view(&s)["mode"], "controller");
}

fn recover(stamp: &Value) -> Value {
    json!({"terminal":"t1","op":"recover","request_id":"local-recovery","target":"offer-001",
           "if_state":stamp, "confirm_receiver_retired":true,"confirm_no_pending_effects":true})
}

#[test]
fn local_recovery_is_permanent_and_audited_even_after_restart() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    let offered = offer(&s);
    ok(&s, offered.clone());
    let claim = take(&s);
    ok(&s, claim.clone());
    assert!(ctrl(&s, recover(&view(&s)["authority"]))["error"].is_object());
    let paused = pause(&s);
    let original = recover(&paused["authority"]);
    for (field, value) in [
        ("target", json!("offer-002")),
        ("confirm_receiver_retired", json!(false)),
        ("confirm_no_pending_effects", Value::Null),
        ("if_state", paused["state"].clone()),
        ("outcome", json!("accepted")),
        ("key", json!(receiver())),
    ] {
        let mut invalid = original.clone();
        invalid[field] = value;
        assert!(ctrl(&s, invalid)["error"].is_object(), "{field}");
    }
    let mut framed = common::framed::Framed::open(&s);
    assert!(framed.call("terminal.control", original.clone())["error"].is_object());
    let pid = get(&s, "t1")["pid"].clone();
    s.json(&["server", "restart"]);
    assert!(ctrl(&s, original)["error"].is_object());
    assert_eq!(view(&s)["mode"], "draining");
    let p = recover(&view(&s)["authority"]);
    let first = ok(&s, p.clone());
    assert_eq!(first["mode"], "human_only");
    assert_eq!(first["recovery"]["request_id"], "local-recovery");
    assert!(first["recovery"]["confirmed_ms"].is_number());
    assert!(first["active"].is_null());
    assert_eq!(first["receipt"]["outcome"], "delivery_unknown");
    assert_eq!(ok(&s, p.clone())["replayed"], true);
    s.json(&["server", "restart"]);
    let v = view(&s);
    assert_eq!(v["mode"], "human_only");
    assert_eq!(v["recovery"], first["recovery"]);
    assert_eq!(get(&s, "t1")["pid"], pid);
    assert_eq!(ok(&s, p)["receipt"], first["receipt"]);
    for old in [offered, claim] {
        let historical = ok(&s, old);
        assert_eq!(historical["receipt"]["outcome"], "issued");
        assert_eq!(historical["mode"], "human_only");
        assert!(historical.get("delivery").is_none());
    }
    for op in ["pause", "resume", "offer", "take", "cancel", "finish", "reconcile", "enroll"] {
        let k = if matches!(op, "finish" | "take") { receiver() } else { key() };
        let denied = ctrl(
            &s,
            json!({"op":op,"terminal":"t1","request_id":format!("late-{op}"),"key":k,
            "target":"offer-001","if_state":v["state"],"context":context(),"outcome":"refused","proof":"d".repeat(64)}),
        );
        assert_eq!(denied["error"]["data"]["kind"], "input_restricted", "{op}: {denied}");
    }
    assert_eq!(s.err(&["send", "t1", "late"]).1["error"]["kind"], "input_restricted");
    touch(&s, "block");
    touch(&s, "done");
    wait_until("program finished", || get(&s, "t1")["state"] == "finished");
    assert_eq!(s.err(&["rm", "t1"]).1["error"]["kind"], "input_restricted");
    assert_eq!(view(&s)["recovery"], first["recovery"]);
}

#[test]
fn human_input_waits_for_durable_pause_or_recovery_and_a_fresh_attachment() {
    use common::framed::Viewer;
    for issued in [false, true] {
        let s = Session::new();
        let body = format!(
            "stty raw -echo; r state=idle; printf ready; exec dd bs=1 of='{}/keys' 2>/dev/null",
            s.root.display()
        );
        run(&s, &["sh", "-c", &script(&s, &body)]);
        wait_until("ready", || text(&s, "t1").contains("ready"));
        guard(&s, true);
        let granted = grant(&s);
        let op = if issued {
            ok(&s, offer(&s));
            ok(&s, take(&s));
            recover(&pause(&s)["authority"])
        } else {
            json!({"op":"pause","terminal":"t1","request_id":"local-001","if_state":granted["authority"]})
        };
        let tmp = s.root.join("state/herdr-core/test/terminals.tmp");
        std::fs::create_dir(&tmp).unwrap();
        let failed = ctrl(&s, op);
        assert_eq!(failed["error"]["data"]["kind"], "unavailable", "{failed}");
        let mut stale = Viewer::attach(&s, "t1", 80, 24, json!({}));
        stale.shows("ready");
        stale.typed(b"premature");
        stale.conn.call("terminal.get", json!({"terminal":"t1"}));
        std::fs::remove_dir(&tmp).unwrap();
        let expected = if issued { "human_only" } else { "human" };
        wait_until("durable release", || {
            ctrl(&s, json!({"op":"inspect","terminal":"t1"}))["result"]["mode"] == expected
        });
        stale.until("retired", |v| v.closed.is_some());
        stale.typed(b"late");
        stale.conn.call("terminal.get", json!({"terminal":"t1"}));
        let mut fresh = Viewer::attach(&s, "t1", 80, 24, json!({}));
        fresh.typed(b"owner");
        let path = s.root.join("keys");
        wait_until("fresh bytes", || std::fs::read(&path).unwrap_or_default().ends_with(b"owner"));
        assert_eq!(std::fs::read(&path).unwrap(), b"owner");
    }
}

#[test]
fn recovery_racing_receiver_finish_has_one_durable_disposition() {
    let s = fixture();
    guard(&s, true);
    grant(&s);
    ok(&s, offer(&s));
    ok(&s, take(&s));
    let paused = pause(&s);
    let recovery = recover(&paused["authority"]);
    let finish = json!({"terminal":"t1","op":"finish","key":receiver(),"request_id":"finish-01",
        "target":"offer-001","if_state":paused["state"],"proof":"d".repeat(64),"outcome":"accepted"});
    let barrier = std::sync::Barrier::new(2);
    let (recovered, finished) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            barrier.wait();
            ctrl(&s, finish.clone())
        });
        barrier.wait();
        (ctrl(&s, recovery.clone()), worker.join().unwrap())
    });
    let unknown = recovered["result"].is_object();
    assert_ne!(unknown, finished["result"].is_object(), "{recovered} / {finished}");
    s.json(&["server", "restart"]);
    let latest = ok(&s, json!({"terminal":"t1","op":"inspect","target":"offer-001"}));
    let (winner, loser) = if unknown {
        assert_eq!(latest["mode"], "human_only");
        assert_eq!(latest["recovery"]["outcome"], "delivery_unknown");
        assert_eq!(latest["receipt"]["outcome"], "issued");
        (recovery, finish)
    } else {
        assert_eq!(latest["mode"], "human");
        assert!(latest.get("recovery").is_none());
        assert_eq!(latest["receipt"]["outcome"], "accepted");
        (finish, recovery)
    };
    assert_eq!(ok(&s, winner)["replayed"], true);
    assert!(ctrl(&s, loser)["error"].is_object());
}

fn strict_grant(s: &Session, id: &str) -> Value {
    ok(
        s,
        json!({"terminal":"t1","op":"resume","if_state":view(s)["state"],"key":key(),
        "context":context(),"guarded":true,"request_id":id}),
    )
}

fn strict_fixture() -> Session {
    let mut s = Session::new();
    // Control when foreground observation can drift independently of OSC.
    s.env.push(("HC_FOREGROUND_MS".into(), "60000".into()));
    let body = "r state=idle; printf ready; w change; r state=working; r state=idle; printf settled; w done";
    run(&s, &["sh", "-c", &script(&s, body)]);
    wait_until("ready", || text(&s, "t1").contains("ready"));
    guard(&s, true);
    s
}

fn cancel_offer(s: &Session, target: &str, id: &str) -> Value {
    ok(
        s,
        json!({"op":"cancel","terminal":"t1","if_state":view(s)["state"],"key":key(),
        "target":target,"request_id":id}),
    )
}

#[test]
fn guarded_offer_and_take_reject_a_completed_intervening_turn_even_with_fresh_state() {
    for pending in [false, true] {
        let s = strict_fixture();
        let granted = strict_grant(&s, "strict-01");
        if pending {
            ok(&s, offer(&s));
        }
        touch(&s, "change");
        wait_until("idle again", || text(&s, "t1").contains("settled"));
        assert_eq!(get(&s, "t1")["status"]["state"], "idle");
        let fresh = if pending { take(&s) } else { offer(&s) };
        assert_ne!(fresh["if_state"], granted["state"]);
        assert_eq!(ctrl(&s, fresh)["error"]["data"]["kind"], "control_stale");
        let v = view(&s);
        assert_eq!(v["mode"], "controller");
        assert_eq!(v["needs_context"], true);
        if pending {
            assert_eq!(v["active"]["outcome"], "pending");
            assert_eq!(cancel_offer(&s, "offer-001", "cancel-001")["needs_context"], true);
        }
        let paused =
            ok(&s, json!({"terminal":"t1","op":"pause","if_state":granted["authority"],"request_id":"pause-001"}));
        assert_eq!(paused["mode"], "human");
        assert_eq!(paused["guarded"], false);
    }
}

#[test]
fn guarded_grant_binds_context_and_cancellation_consumes_only_its_matching_offer() {
    let s = strict_fixture();
    let p = json!({"terminal":"t1","op":"resume","if_state":view(&s)["state"],"key":key(),
        "context":context(),"guarded":true,"request_id":"strict-01"});
    assert_eq!(ok(&s, p.clone())["guarded"], true);
    let mut wrong = offer(&s);
    wrong["context"] = json!("f".repeat(64));
    assert_eq!(ctrl(&s, wrong)["error"]["data"]["kind"], "input_restricted");
    ok(&s, offer(&s));
    let mut wrong = take(&s);
    wrong["context"] = json!("e".repeat(64));
    assert_eq!(ctrl(&s, wrong)["error"]["data"]["kind"], "input_restricted");
    let unrelated = cancel_offer(&s, "unrelated-1", "cancel-001");
    assert_eq!(unrelated["needs_context"], false);
    assert_eq!(unrelated["active"]["request_id"], "offer-001");
    let late = take(&s);
    let r = cancel_offer(&s, "offer-001", "cancel-002");
    assert_eq!(r["needs_context"], true);
    assert_eq!(r["mode"], "controller");
    assert!(ctrl(&s, late)["error"].is_object());
    assert!(ctrl(&s, take(&s))["error"].is_object());
    assert_eq!(ok(&s, p)["needs_context"], true, "an old resume cannot rearm");
    let mut second = offer(&s);
    second["request_id"] = json!("offer-002");
    assert!(ctrl(&s, second.clone())["error"].is_object());
    let renewed = strict_grant(&s, "strict-02");
    second["if_state"] = renewed["state"].clone();
    ok(&s, second);
    let mut claim = take(&s);
    claim["target"] = json!("offer-002");
    let delivered = ok(&s, claim.clone());
    assert_eq!(delivered["delivery"]["context"], context());
    assert_eq!(delivered["delivery"]["id"], "offer-002");
    assert!(ok(&s, claim).get("delivery").is_none());
}

#[test]
fn guarded_expiry_consumes_context_but_the_legacy_default_is_unchanged() {
    for strict in [false, true] {
        let s = strict_fixture();
        if strict {
            strict_grant(&s, "strict-01");
        } else {
            grant(&s);
        }
        let mut p = offer(&s);
        p["expires_ms"] = json!(herdr_core::runtime::now_ms() + 400);
        ok(&s, p.clone());
        wait_until("expired", || view(&s)["active"].is_null());
        let r = ok(&s, p);
        assert_eq!(r["receipt"]["outcome"], "expired");
        assert_eq!(r["needs_context"], strict);
        assert!(ctrl(&s, take(&s))["error"].is_object());
        let mut second = offer(&s);
        second["request_id"] = json!("offer-002");
        assert_eq!(ctrl(&s, second)["error"].is_object(), strict);
        assert_eq!(pause(&s)["mode"], "human");
    }
}

#[test]
fn guarded_input_revision_tracks_declined_typing_without_accepting_bytes() {
    use common::framed::Viewer;
    let s = strict_fixture();
    strict_grant(&s, "strict-01");
    let mut viewer = Viewer::attach(&s, "t1", 80, 24, json!({}));
    viewer.shows("ready");
    let mut observer = Viewer::attach(&s, "t1", 80, 24, json!({"observe":true}));
    observer.typed(b"ignored");
    observer.conn.call("terminal.get", json!({"terminal":"t1"}));
    viewer.conn.send(viewer.channel, herdr_core::wire::AUTOMATIC_INPUT, b"reply");
    viewer.conn.call("terminal.get", json!({"terminal":"t1"}));
    ok(&s, offer(&s));
    viewer.typed(b"intervening");
    viewer.conn.call("terminal.get", json!({"terminal":"t1"}));
    assert_eq!(ctrl(&s, take(&s))["error"]["data"]["kind"], "control_stale");
    assert_eq!(pause(&s)["mode"], "human");
    assert!(!text(&s, "t1").contains("intervening"));
}

#[test]
fn guarded_grant_rejects_changed_foreground_without_an_osc_transition() {
    let mut s = Session::new();
    s.env.push(("HC_FOREGROUND_MS".into(), "50".into()));
    run(&s, &["sh", "-c", &script(&s, "r state=idle; w next; exec sleep 60")]);
    wait_until("shell observed", || {
        get(&s, "t1")["foreground"]["name"].as_str().is_some_and(|name| name.contains("sh"))
    });
    guard(&s, true);
    strict_grant(&s, "strict-01");
    touch(&s, "next");
    wait_until("program replaced", || get(&s, "t1")["foreground"]["name"] == "sleep");
    assert_eq!(ctrl(&s, offer(&s))["error"]["data"]["kind"], "control_stale");
    assert_eq!(pause(&s)["mode"], "human");
}

#[test]
fn guarded_cannot_be_supplied_or_downgraded_on_an_offer_or_take() {
    let s = strict_fixture();
    strict_grant(&s, "strict-01");
    let mut p = offer(&s);
    p["guarded"] = json!(false);
    assert_eq!(ctrl(&s, p)["error"]["data"]["kind"], "invalid_params");
    ok(&s, offer(&s));
    let mut claim = take(&s);
    claim["guarded"] = json!(true);
    assert_eq!(ctrl(&s, claim)["error"]["data"]["kind"], "invalid_params");
    assert_eq!(ok(&s, take(&s))["delivery"]["id"], "offer-001");
}

#[test]
fn guarded_repeated_status_consumes_the_sample_until_deliberate_rearm() {
    let mut s = Session::new();
    s.env.push(("HC_FOREGROUND_MS".into(), "60000".into()));
    let body = "r state=idle; printf ready; w again; r state=idle; printf repeated; w done";
    run(&s, &["sh", "-c", &script(&s, body)]);
    wait_until("ready", || text(&s, "t1").contains("ready"));
    guard(&s, true);
    let granted = strict_grant(&s, "strict-01");
    let before = get(&s, "t1");
    touch(&s, "again");
    wait_until("same status", || text(&s, "t1").contains("repeated"));
    let after = get(&s, "t1");
    for field in ["turn", "status", "status_ms"] {
        assert_eq!(before[field], after[field]);
    }
    assert_eq!(ctrl(&s, offer(&s))["error"]["data"]["kind"], "control_stale");
    assert_eq!(view(&s)["needs_context"], true);
    let renewed = strict_grant(&s, "strict-02");
    assert_ne!(renewed["authority"], granted["authority"]);
    assert_eq!(renewed["needs_context"], false);
    ok(&s, offer(&s));
    assert_eq!(ok(&s, take(&s))["delivery"]["id"], "offer-001");
}

#[test]
fn guarded_grant_needs_a_positive_status_before_fencing_a_starting_terminal() {
    let s = Session::new();
    run(&s, &["sh", "-c", &script(&s, "printf ready; w done")]);
    wait_until("ready", || text(&s, "t1").contains("ready"));
    guard(&s, true);
    let request = json!({"op":"resume","terminal":"t1","key":key(),"if_state":view(&s)["state"],
        "context":context(),"guarded":true,"request_id":"strict-01"});
    assert_eq!(ctrl(&s, request)["error"]["data"]["kind"], "input_restricted");
    assert_eq!(view(&s)["mode"], "human");
    assert_eq!(grant(&s)["mode"], "controller");
    assert_eq!(pause(&s)["mode"], "human");
}
