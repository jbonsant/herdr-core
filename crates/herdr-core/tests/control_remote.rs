#![cfg(unix)]
mod common;

use common::framed::Viewer;
use common::*;
use herdr_core::wire;
use serde_json::{Value, json};
use std::fs;

const TARGET: &str = "rohan/t1";

fn control(owner: &Session, op: &str, expected: &str) -> Value {
    let mut conn = owner.connect();
    let view = conn.call(1, "terminal.control", json!({"terminal":"t1", "op":"inspect"}));
    let mut params = json!({
        "terminal":"t1", "op":op, "if_state":view["result"]["state"], "request_id":format!("remote-{op}")
    });
    if op != "pause" {
        params["key"] = "a".repeat(64).into();
    }
    if op == "resume" {
        params["context"] = "c".repeat(64).into();
    }
    let reply = conn.call(2, "terminal.control", params);
    assert_eq!(reply["result"]["mode"], expected, "{reply}");
    reply["result"]["state"].clone()
}

fn pair() -> (Session, Session) {
    let owner = Session::new();
    let mut desk = Session::new();
    desk.env.push(fake_ssh(&desk, &[("rohan", &owner)]));
    let body = format!(
        "stty raw -echo; r state=idle; printf ready; w show; printf update; w release; printf released; \
         exec dd bs=1 of='{}/input' 2>/dev/null",
        owner.root.display()
    );
    assert_eq!(run(&owner, &["--name", "one", "sh", "-c", &script(&owner, &body)]), "t1");
    wait_until("ready", || text(&owner, "t1").contains("ready"));
    control(&owner, "enroll", "human");
    desk.json(&["machine", "add", "rohan"]);
    (owner, desk)
}

fn try_input(viewer: &mut Viewer) {
    viewer.typed(b"typed");
    viewer.conn.send(viewer.channel, wire::AUTOMATIC_INPUT, b"automatic");
    // Follow both frames with a round trip to the same source over the same line.
    let reply = viewer.conn.call("terminal.get", json!({"terminal":TARGET}));
    assert_eq!(reply["result"]["address"], TARGET, "{reply}");
}

#[test]
fn relayed_viewers_keep_reading_but_only_a_new_attach_regains_input() {
    let (owner, desk) = pair();
    let mut existing = Viewer::attach(&desk, TARGET, 80, 24, json!({}));
    existing.shows("ready");
    control(&owner, "resume", "controller");

    // No observe flag. The source must enforce observation on both generations.
    let mut during = Viewer::attach(&desk, TARGET, 80, 24, json!({}));
    let mut watcher = Viewer::attach(&desk, TARGET, 80, 24, json!({"observe":true}));
    during.shows("ready");
    watcher.shows("ready");
    try_input(&mut existing);
    try_input(&mut during);
    touch(&owner, "show");
    for v in [&mut existing, &mut during, &mut watcher] {
        v.shows("update");
    }

    control(&owner, "pause", "human");
    for v in [&mut existing, &mut during] {
        v.until("old stream retired", |v| v.closed.is_some());
        assert_eq!(v.closed.as_ref().unwrap()["reason"], "input_authority_changed");
        try_input(v);
    }
    let resumed =
        watcher.conn.call("terminal.attach", json!({"terminal":TARGET, "cols":80, "rows":24, "resumed":true}));
    assert_eq!(resumed["error"]["data"]["kind"], "input_restricted", "{resumed}");
    touch(&owner, "release");
    watcher.shows("released");
    try_input(&mut watcher);
    let mut fresh = Viewer::attach(&desk, TARGET, 80, 24, json!({}));
    fresh.shows("released");
    fresh.typed(b"fresh\r");
    let log = owner.root.join("input");
    wait_until("fresh marker", || fs::read(&log).unwrap_or_default().ends_with(b"fresh\r"));
    assert_eq!(fs::read(log).unwrap(), b"fresh\r");
}

#[test]
fn remote_input_rules_follow_the_target_and_leave_its_neighbor_alone() {
    let (owner, desk) = pair();
    let neighbor = run(&owner, &["sh", "-c", "stty raw -echo; printf ready; exec cat"]);
    let remote = format!("rohan/{neighbor}");
    let mut sibling = Viewer::attach(&desk, &remote, 80, 24, json!({}));
    sibling.shows("ready");
    let state = control(&owner, "resume", "controller");
    let mut conn = desk.connect();
    for (method, params) in [
        ("terminal.keys", json!({"terminal":TARGET, "keys":["x"]})),
        ("terminal.send", json!({"terminal":"rohan/one", "text":"forced", "force":true})),
        ("terminal.interrupt", json!({"terminal":TARGET, "timeout":0.1})),
    ] {
        let reply = conn.call(1, method, params);
        assert_eq!(reply["error"]["data"]["kind"], "input_restricted", "{method}: {reply}");
    }

    // Control changes require a direct request to the owner.
    let pause = json!({"terminal":TARGET, "op":"pause", "if_state":state, "request_id":"relay-pause"});
    assert!(conn.call(2, "terminal.control", pause)["error"].is_object());
    let current = owner.connect().call(1, "terminal.control", json!({"terminal":"t1", "op":"inspect"}));
    assert_eq!(current["result"]["mode"], "controller");
    assert_eq!(current["result"]["state"], state);

    let reply = conn.call(3, "terminal.keys", json!({"terminal":remote, "keys":["x"]}));
    assert!(reply["result"].is_object(), "{reply}");
    sibling.shows("x");
    control(&owner, "pause", "human");
    sibling.typed(b"next");
    sibling.shows("xnext");
}
