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
