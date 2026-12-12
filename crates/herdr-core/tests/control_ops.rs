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
