#![cfg(unix)]
mod common;

use common::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[test]
fn control_never_starts_a_core_or_selects_a_remote_terminal() {
    let s = Session::new();
    for args in [&["control", "t1"][..], &["control", "t1", "--pause"]] {
        s.err(args);
        assert!(!s.connect_ok());
    }
    for target in ["example", "machine/t1"] {
        assert_eq!(s.err(&["control", target, "--pause"]).1["error"]["kind"], "usage");
    }
}

fn mutate(s: &Session, mut p: Value) -> Value {
    p["terminal"] = "t1".into();
    p["if_state"] = s.json(&["control", "t1"])["state"].clone();
    let r = s.connect().call(1, "terminal.control", p);
    assert!(r["result"].is_object(), "{r}");
    r["result"].clone()
}

fn controlled() -> Session {
    let s = Session::new();
    run(&s, &["sh", "-c", &script(&s, "r state=idle; w done")]);
    wait_until("idle", || get(&s, "t1")["status"]["state"] == "idle");
    assert_eq!(s.json(&["control", "t1", "--pause"])["mode"], "unmanaged");
    mutate(
        &s,
        json!({"op":"enroll","request_id":"enroll-01","key":"a".repeat(64),
        "receiver_hash":format!("{:x}", Sha256::digest("b".repeat(64)))}),
    );
    mutate(&s, json!({"op":"resume","request_id":"resume-01","key":"a".repeat(64),"context":"c".repeat(64)}));
    assert_eq!(s.json(&["control", "t1"])["mode"], "controller");
    s
}

#[test]
fn control_pauses_once_without_stopping_the_program() {
    let s = controlled();
    let pid = get(&s, "t1")["pid"].clone();
    let r = s.json(&["control", "t1", "--pause"]);
    assert_eq!(r["mode"], "human");
    assert_eq!(r["receipt"]["outcome"], "paused");
    let again = s.json(&["control", "t1", "--pause"]);
    assert_eq!(again["state"], r["state"]);
    assert_eq!(get(&s, "t1")["pid"], pid);
}

#[test]
fn control_never_claims_human_input_while_an_issued_offer_is_unresolved() {
    let s = controlled();
    mutate(
        &s,
        json!({"op":"offer","request_id":"offer-001","key":"a".repeat(64),"context":"c".repeat(64),
        "kind":"prompt","turn":"turn-A","text":"test","expires_ms":herdr_core::runtime::now_ms()+30000}),
    );
    mutate(
        &s,
        json!({"op":"take","request_id":"claim-001","target":"offer-001","key":"b".repeat(64),
        "context":"c".repeat(64),"turn":"turn-A"}),
    );
    for _ in 0..2 {
        let r = s.json(&["control", "t1", "--pause"]);
        assert_eq!(r["mode"], "draining");
        assert_eq!(r["active"]["outcome"], "issued");
        assert!(r.get("delivery").is_none());
    }
}

#[test]
fn pinned_control_build_refuses_updates_before_contact_or_replacement() {
    if option_env!("HC_CONTROL_PIN").is_none() {
        return;
    }
    let mut s = Session::new();
    s.env.push(("HERDR_RELEASES_URL".into(), "file:///missing".into()));
    for args in [
        &["update"][..],
        &["update", "--version", "0.1.23"],
        &["update", "--from", "missing", "--force"],
        &["machine", "update", "example"],
        &["machine", "add", "--install", "example"],
    ] {
        let (_, error) = s.err(args);
        assert_eq!(error["error"]["kind"], "refused");
        assert!(!s.connect_ok());
    }
}

#[test]
fn recovery_requires_the_post_pause_authority_target_and_both_confirmations() {
    let s = controlled();
    mutate(
        &s,
        json!({"op":"offer","request_id":"offer-001","key":"a".repeat(64),"context":"c".repeat(64),
        "kind":"prompt","turn":"turn-A","text":"test","expires_ms":herdr_core::runtime::now_ms()+30000}),
    );
    let issued = mutate(
        &s,
        json!({"op":"take","request_id":"claim-001","target":"offer-001","key":"b".repeat(64),
        "context":"c".repeat(64),"turn":"turn-A"}),
    );
    let old = issued["authority"].as_str().unwrap();
    let paused = s.json(&["control", "t1", "--pause"]);
    let stamp = paused["authority"].as_str().unwrap();
    let args = [
        "control",
        "t1",
        "--recover",
        "offer-001",
        "--authority",
        stamp,
        "--confirm-receiver-retired",
        "--confirm-no-pending-effects",
    ];
    s.err(&args[..7]);
    s.err(&args[..6]);
    for (i, value) in [(1, "worker/t1"), (3, "offer-002"), (5, old)] {
        let mut wrong = args;
        wrong[i] = value;
        s.err(&wrong);
    }
    assert_eq!(s.json(&["control", "t1"])["mode"], "draining");
    let r = s.json(&args);
    assert_eq!(r["mode"], "human_only");
    assert_eq!(r["recovery"]["outcome"], "delivery_unknown");
    assert_eq!(r["recovery"]["target"], "offer-001");
    assert_eq!(r["recovery"]["authority"], stamp);
    assert_eq!(r["receipt"]["outcome"], "delivery_unknown");
    assert_eq!(r["receiver_configured"], false);
    assert!(r.get("delivery").is_none());
    assert_eq!(s.json(&["control", "t1", "--pause"])["mode"], "human_only");
}

#[test]
fn guarded_capability_is_negotiated_and_receipt_capacity_is_visible() {
    let s = controlled();
    let hello = s.connect().call(1, "hello", json!({}));
    assert!(hello["result"]["features"].as_array().unwrap().contains(&json!("input_control_guarded_v1")));
    let r = s.json(&["control", "t1"]);
    assert_eq!(r["guarded"], false);
    assert_eq!(r["receipt_capacity"], 4096);
    assert_eq!(r["receipts_remaining"], 4094);
    let paused = s.json(&["control", "t1", "--pause"]);
    assert_eq!(paused["receipts_remaining"], 4093);
    let resumed = mutate(
        &s,
        json!({"op":"resume","request_id":"resume-02","key":"a".repeat(64),"context":"c".repeat(64),"guarded":true}),
    );
    assert_eq!(resumed["guarded"], true);
    assert_eq!(s.json(&["control", "t1"])["guarded"], true);
    assert_eq!(s.json(&["control", "t1", "--pause"])["guarded"], false);
}
