#![cfg(unix)]
mod common;

use common::framed::Viewer;
use common::*;
use herdr_core::wire;
use serde_json::{Value, json};
use std::fs;

fn control(s: &Session, t: &str, mut params: Value) -> Value {
    params["terminal"] = t.into();
    let reply = s.connect().call(1, "terminal.control", params);
    assert!(!reply.to_string().contains(&"a".repeat(64)), "control returned the key");
    assert!(reply["result"]["state"].is_string(), "{reply}");
    reply["result"].clone()
}

fn inspect(s: &Session, t: &str, mode: &str) -> Value {
    let current = control(s, t, json!({"op": "inspect"}));
    assert_eq!(current["mode"], mode, "{current}");
    current
}

fn enroll(s: &Session, t: &str) {
    let before = inspect(s, t, "unmanaged");
    let params = json!({"op":"enroll", "request_id":"enroll-01", "if_state":before["state"], "key":"a".repeat(64)});
    let enrolled = control(s, t, params);
    assert_eq!(enrolled["mode"], "human");
    assert_ne!(enrolled["state"], before["state"]);
}

fn resume(s: &Session, t: &str) {
    let before = inspect(s, t, "human");
    let params = json!({
        "op":"resume", "request_id":"resume-01", "if_state":before["state"],
        "key":"a".repeat(64), "context":"c".repeat(64)
    });
    let resumed = control(s, t, params);
    assert_eq!(resumed["mode"], "controller");
    assert_ne!(resumed["state"], before["state"]);
}

fn legacy_input_refused(s: &Session, t: &str) {
    let mut conn = s.connect();
    for (method, params) in [
        ("terminal.keys", json!({"terminal":t, "keys":["enter"]})),
        ("terminal.send", json!({"terminal":t, "text":"forced", "force":true})),
        ("terminal.interrupt", json!({"terminal":t, "timeout":0.1})),
    ] {
        let reply = conn.call(1, method, params);
        assert_eq!(reply["error"]["data"]["kind"], "input_restricted", "{method}: {reply}");
    }
}

// Both frames are processed synchronously before the following RPC on this connection.
fn try_input(v: &mut Viewer, t: &str) {
    v.typed(b"typed");
    v.conn.send(v.channel, wire::AUTOMATIC_INPUT, b"automatic");
    let reply = v.conn.call("terminal.get", json!({"terminal":t}));
    assert!(reply["result"].is_object(), "{reply}");
}

#[test]
fn only_a_fresh_human_attach_can_write_after_pause() {
    let s = Session::new();
    let input = s.root.join("input");
    let body = "stty raw -echo; r state=idle; printf ready; dd bs=1 count=6 >input 2>/dev/null; \
                w show; printf live; exec dd bs=1 >>input 2>/dev/null";
    let program = script(&s, &format!("cd '{}' || exit; {body}", s.root.display()));
    let t = run(&s, &["sh", "-c", &program]);
    wait_until("program ready", || text(&s, &t).contains("ready"));
    enroll(&s, &t);
    legacy_input_refused(&s, &t);

    let mut human = Viewer::attach(&s, &t, 80, 24, json!({}));
    human.shows("ready");
    human.typed(b"first\r");
    wait_until("human input", || fs::read(&input).unwrap_or_default() == b"first\r");
    resume(&s, &t);
    legacy_input_refused(&s, &t);
    // Ordinary attach, deliberately without asking to observe.
    let mut observer = Viewer::attach(&s, &t, 80, 24, json!({}));
    observer.shows("ready");
    try_input(&mut human, &t);
    try_input(&mut observer, &t);
    touch(&s, "show");
    observer.shows("live");

    let before = inspect(&s, &t, "controller");
    let paused = control(&s, &t, json!({"op":"pause", "request_id":"pause-01", "if_state":before["state"]}));
    assert_eq!(paused["mode"], "human");
    legacy_input_refused(&s, &t);
    try_input(&mut human, &t);
    try_input(&mut observer, &t);
    let mut fresh = Viewer::attach(&s, &t, 80, 24, json!({}));
    fresh.shows("live");
    fresh.typed(b"last\r");

    // The final marker follows all attempted writes in PTY order.
    wait_until("fresh input", || fs::read(&input).unwrap_or_default().ends_with(b"last\r"));
    assert_eq!(fs::read(input).unwrap(), b"first\rlast\r");
}

#[test]
fn restart_keeps_the_program_and_restrictions_but_returns_typing_to_a_human() {
    let s = Session::new();
    let t = run(&s, &["sh", "-c", "stty raw -echo; printf ready; exec cat"]);
    wait_until("program ready", || text(&s, &t).contains("ready"));
    let hello = s.connect().call(1, "hello", json!({}));
    let features = hello["result"]["features"].as_array().unwrap();
    assert!(features.iter().any(|f| f == "input_control_v1"), "{hello}");
    let pid = get(&s, &t)["pid"].clone();
    assert!(pid.is_number());
    enroll(&s, &t);
    resume(&s, &t);
    let snapshot = s.connect().call(1, "events.subscribe", json!({"terminal":t}));
    let public = &snapshot["result"]["terminals"][0];
    assert_eq!(public["address"], t);
    for record in [public, &get(&s, &t)] {
        assert!(record.get("control").is_none() && record.get("input_control").is_none());
        assert!(!record.to_string().contains(&"a".repeat(64)));
        assert!(!record.to_string().contains(&"c".repeat(64)));
    }
    s.json(&["server", "restart"]);
    assert_eq!(get(&s, &t)["pid"], pid);
    inspect(&s, &t, "human");
    legacy_input_refused(&s, &t);
    let mut fresh = Viewer::attach(&s, &t, 80, 24, json!({}));
    fresh.typed(b"still here");
    fresh.shows("still here");
}

#[test]
fn human_draft_and_an_old_observation_both_prevent_grant() {
    let s = Session::new();
    let t = run(&s, &["sh", "-c", "stty raw -echo; printf ready; exec cat"]);
    wait_until("ready", || text(&s, &t).contains("ready"));
    enroll(&s, &t);
    let mut human = Viewer::attach(&s, &t, 80, 24, json!({}));
    let before = inspect(&s, &t, "human");
    human.typed(b"draft");
    human.shows("draft");
    let mut p = json!({"terminal":t,"op":"resume","request_id":"old-revision","if_state":before["state"],"key":"a".repeat(64),"context":"c".repeat(64)});
    assert_eq!(s.connect().call(1, "terminal.control", p.clone())["error"]["data"]["kind"], "control_stale");
    p["if_state"] = inspect(&s, &t, "human")["state"].clone();
    assert_eq!(s.connect().call(2, "terminal.control", p.clone())["error"]["data"]["kind"], "input_restricted");
    human.typed(b"\x15");
    human.conn.call("terminal.get", json!({"terminal":t}));
    assert_eq!(s.connect().call(3, "terminal.control", p)["error"]["data"]["kind"], "control_stale");
    resume(&s, &t);
    assert_eq!(s.err(&["kill", &t]).1["error"]["kind"], "input_restricted");
    assert_eq!(s.json(&["control", &t, "--pause"])["mode"], "human");
}

#[test]
fn a_viewer_reply_invalidates_the_sample_even_if_classified_as_automatic() {
    let s = Session::new();
    let t = run(&s, &["sh", "-c", "stty raw -echo; printf ready; exec cat"]);
    wait_until("ready", || text(&s, &t).contains("ready"));
    enroll(&s, &t);
    let mut human = Viewer::attach(&s, &t, 80, 24, json!({}));
    let before = inspect(&s, &t, "human");
    human.conn.send(human.channel, wire::AUTOMATIC_INPUT, b"reply");
    human.conn.call("terminal.get", json!({"terminal":t}));
    assert_ne!(inspect(&s, &t, "human")["state"], before["state"]);
}

#[test]
fn pause_racing_a_take_preserves_a_single_writer() {
    for n in 0..4 {
        let s = Session::new();
        run(&s, &["sh", "-c", &script(&s, "r state=idle; w done")]);
        wait_until("ready", || get(&s, "t1")["status"]["state"] == "idle");
        use sha2::{Digest, Sha256};
        let rec = format!("{:x}", Sha256::digest("b".repeat(64)));
        control(
            &s,
            "t1",
            json!({"op":"enroll","request_id":"enroll-001","key":"a".repeat(64),"receiver_hash":rec,"if_state":inspect(&s,"t1","unmanaged")["state"]}),
        );
        resume(&s, "t1");
        let g = inspect(&s, "t1", "controller");
        let v = control(
            &s,
            "t1",
            json!({"op":"offer","request_id":"offer-001","key":"a".repeat(64),"kind":"prompt","text":"sample","context":"c".repeat(64),"expires_ms":herdr_core::runtime::now_ms()+30000,"turn":"A","if_state":g["state"]}),
        );
        let take = json!({"op":"take","terminal":"t1","request_id":"claim-001","target":"offer-001","key":"b".repeat(64),"turn":"A","context":"c".repeat(64),"if_state":v["state"]});
        let pause =
            json!({"op":"pause","terminal":"t1","request_id":format!("revoking-{n}"),"if_state":g["authority"]});
        let barrier = std::sync::Barrier::new(2);
        let (grant, revoked) = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                barrier.wait();
                s.connect().call(1, "terminal.control", take)
            });
            barrier.wait();
            let paused = s.connect().call(2, "terminal.control", pause);
            (worker.join().unwrap(), paused)
        });
        assert!(matches!(revoked["result"]["mode"].as_str(), Some("human" | "draining")), "{revoked}");
        let issued = grant["result"]["delivery"].is_object();
        let state = inspect(&s, "t1", if issued { "draining" } else { "human" });
        assert_eq!(state["active"].is_object(), issued);
        assert!(!issued || revoked["result"]["mode"] == "draining");
    }
}
