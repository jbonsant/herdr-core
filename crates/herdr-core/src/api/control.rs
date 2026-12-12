//! Optional, owner-local input control. No request here is translated into
//! terminal input. Only a cooperating application can take a structured offer.
use super::*;
use crate::{runtime::State, terminals::parse_id};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const RECEIPT_CAPACITY: usize = 4096;

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlOp {
    Inspect,
    Enroll,
    Resume,
    Pause,
    Offer,
    Cancel,
    Take,
    Finish,
    Reconcile,
    Recover,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ControlParams {
    /// Exact local address. Send directly to the owning core.
    terminal: String,
    op: ControlOp,
    /// State from a fresh inspection of the same terminal and program.
    if_state: Option<String>,
    /// Unique per protected terminal. Reuse only for the identical request.
    request_id: Option<String>,
    /// Operator key or (only for take and finish) application key. 32 random bytes as lowercase hex.
    key: Option<String>,
    /// Enrollment only. SHA-256 of the receiver key's ASCII encoding. Omit to disable handoff.
    receiver_hash: Option<String>,
    /// Reconciled context digest, lowercase SHA-256.
    context: Option<String>,
    /// Resume only. Bind offer and take to the same observed program, turn and input revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    guarded: Option<bool>,
    /// Offer ID for cancellation, receipt inspection, take or settlement.
    target: Option<String>,
    /// prompt or interrupt. Interrupts never send a key.
    kind: Option<String>,
    /// Required on an interrupt offer. Digest of independently verified user authorization.
    intent: Option<String>,
    /// Application turn ID. The receiver must independently verify it.
    turn: Option<String>,
    /// Prompt body. Kept in memory only.
    text: Option<String>,
    /// Offer expiry, Unix milliseconds, at most one minute ahead.
    expires_ms: Option<u64>,
    /// Receiver-reported outcome or an independently reconciled disposition.
    outcome: Option<String>,
    /// SHA-256 reference to evidence held by the trusted caller.
    proof: Option<String>,
    /// Recovery only. The local operator confirms the receiver is permanently retired.
    #[serde(skip_serializing_if = "Option::is_none")]
    confirm_receiver_retired: Option<bool>,
    /// Recovery only. No pending or delayed effect can still occur.
    #[serde(skip_serializing_if = "Option::is_none")]
    confirm_no_pending_effects: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectedRun {
    /// Direct program only, with no template, parent or remote selector.
    pub(super) run: RunParams,
    /// Operator key. Never passed to the program.
    pub(super) key: String,
    pub(super) receiver_hash: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct ControlReceipt {
    request_id: String,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<String>,
}

#[derive(Serialize, JsonSchema)]
pub struct Delivery {
    id: String,
    kind: String,
    intent: Option<String>,
    turn: String,
    context: String,
    text: Option<String>,
    expires_ms: u64,
}

/// Permanent local attestation. No assertion about whether delivery previously happened.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct Recovery {
    request_id: String,
    target: String,
    authority: String,
    confirmed_ms: u64,
    outcome: String,
}

#[derive(Serialize, JsonSchema)]
pub struct ControlResult {
    /// Current authority, even when a historical receipt was requested.
    mode: String,
    state: String,
    /// A credential is provisioned. The receiver still has to qualify each operation.
    receiver_configured: bool,
    /// Controller retains the viewer fence but needs new context.
    needs_context: bool,
    /// The current controller opted into binding at resume. Check needs_context before offering.
    guarded: bool,
    /// Regular receipt limit per retained terminal, excluding emergency settlement capacity.
    receipt_capacity: usize,
    /// Regular slots remaining. A prior cancellation may require two slots.
    receipts_remaining: usize,
    /// Separate revoke stamp. Unaffected by progress reports.
    authority: String,
    /// Custom build identifier. Ordinary version negotiation stays upstream-compatible.
    build: String,
    active: Option<ControlReceipt>,
    /// Present only after permanent human-only recovery. Earlier receipts remain intact.
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery: Option<Recovery>,
    receipt: Option<ControlReceipt>,
    replayed: bool,
    /// Only on the first successful take. Never returned by inspection or replay.
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery: Option<Delivery>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    digest: String,
    receipt: ControlReceipt,
}

#[derive(Clone, Serialize, Deserialize)]
struct Ticket {
    id: String,
    kind: String,
    intent: Option<String>,
    turn: String,
    expires_ms: u64,
    revision: u64,
    issued: bool,
    #[serde(skip)]
    text: Option<String>,
}

/// Lives only inside the private registry, never the public terminal record.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Control {
    owner: String,
    receiver: Option<String>,
    generation: u64,
    #[serde(skip)]
    grant: u64,
    #[serde(skip)]
    controller: bool,
    #[serde(skip)]
    context: Option<String>,
    // Excludes receipt bookkeeping so recording an offer does not invalidate its own grant.
    #[serde(skip)]
    guard: Option<String>,
    // The original issued ticket remains on disk even in human-only mode.
    active: Option<Ticket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<Recovery>,
    // Human input is still fenced until a caller witnesses a successful registry flush.
    #[serde(skip)]
    releasing: bool,
    history: BTreeMap<String, Entry>,
}

fn hash(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn id_ok(s: &str) -> bool {
    (8..=96).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn stale() -> RpcError {
    RpcError::new("control_stale", "control state changed", "inspect again and reconcile")
}
pub(crate) fn restricted() -> RpcError {
    RpcError::new("input_restricted", "input is protected", "inspect terminal.control on the owning core")
}
fn invalid() -> RpcError {
    RpcError::invalid_params("invalid control fields for this operation")
}

impl Control {
    pub(super) fn new(key: &str, receiver: Option<String>) -> Result<Self, RpcError> {
        if !hex(key) || receiver.as_ref().is_some_and(|s| !hex(s) || s == &hash(key)) {
            return Err(invalid());
        }
        Ok(Self {
            owner: hash(key),
            receiver,
            generation: 1,
            grant: 0,
            controller: false,
            context: None,
            guard: None,
            active: None,
            recovery: None,
            releasing: false,
            history: BTreeMap::new(),
        })
    }
    pub(super) fn check_new(&self, st: &State) -> Result<(), RpcError> {
        if st.reg.controls.values().any(|c| c.owner == self.owner) {
            return Err(RpcError::new(
                "conflict",
                "operator key already reserved on this core",
                "reconcile the original enrollment",
            ));
        }
        Ok(())
    }
    pub(crate) fn observing(&self) -> bool {
        self.controller || self.releasing || (self.active.is_some() && self.recovery.is_none())
    }
    pub(crate) fn retain_evidence(&self) -> bool {
        self.observing() || self.recovery.is_some()
    }
    fn mode(&self) -> &'static str {
        if self.controller {
            "controller"
        } else if self.observing() {
            "draining"
        } else if self.recovery.is_some() {
            "human_only"
        } else {
            "human"
        }
    }
    fn settle(&mut self, outcome: &str, proof: Option<String>) {
        let Some(ticket) = self.active.take() else { return };
        if self.guard.is_some() {
            self.context = None;
        }
        let r = &mut self.history.get_mut(&ticket.id).expect("offer receipt").receipt;
        r.outcome = outcome.to_owned();
        r.proof = proof;
    }
    /// Invalidate a grant before reconnecting a holder or replacing a program.
    /// A possibly delivered message must never be issued again.
    pub(crate) fn revoke(&mut self) {
        self.grant = self.grant.saturating_add(1);
        self.controller = false;
        self.context = None;
        self.guard = None;
        if self.active.as_ref().is_some_and(|p| !p.issued) {
            self.settle("cancelled", None);
        }
        self.generation = self.generation.saturating_add(1);
    }
    fn verify(&self, p: &ControlParams) -> Result<(), RpcError> {
        let expected = match p.op {
            ControlOp::Take | ControlOp::Finish => self.receiver.as_ref().ok_or_else(restricted)?,
            ControlOp::Pause | ControlOp::Recover => return Ok(()),
            _ => &self.owner,
        };
        if !p.key.as_deref().is_some_and(|k| hex(k) && &hash(k) == expected) {
            return Err(restricted());
        }
        Ok(())
    }
    fn current(&self, p: &ControlParams) -> Result<&Ticket, RpcError> {
        self.active.as_ref().filter(|a| Some(&a.id) == p.target.as_ref()).ok_or_else(stale)
    }
    fn matching_context(&self, p: &ControlParams) -> bool {
        self.context.is_some() && self.context == p.context
    }
}

// Capture only facts available to Core. The runtime still owns final admission.
fn grant_sample(t: &Terminal, revision: u64) -> String {
    hash(
        serde_json::to_vec(&(
            t.created_ms,
            t.program_started_ms,
            t.pid,
            &t.holder,
            &t.scope,
            &t.foreground,
            t.turn,
            t.status_ms,
            revision,
        ))
        .unwrap(),
    )
}

impl State {
    pub(crate) fn guarded(&self, id: u32) -> bool {
        self.reg.controls.get(&id).is_some_and(|c| c.guard.is_some())
    }

    fn guard_changed(&self, id: u32) -> bool {
        self.reg.controls.get(&id).and_then(|c| c.guard.as_ref()).is_some_and(|expected| {
            let revision = self.gates.get(&id).map_or(0, |g| g.revision);
            expected != &grant_sample(&self.reg.terminals[&id], revision)
        })
    }

    pub(crate) fn protected(&self, id: u32) -> bool {
        self.reg.controls.contains_key(&id)
    }
    pub(crate) fn observing(&self, id: u32) -> bool {
        self.reg.controls.get(&id).is_some_and(Control::observing)
    }
}

impl Core {
    // On storage failure keep both current and newly attached viewers read-only.
    // A later inspection of the same durable generation can complete the release.
    fn release_flushed(&self, st: &mut State, id: u32, revision: Option<u64>) {
        if let Some(c) = st.reg.controls.get_mut(&id)
            && Some(c.generation) == revision
            && std::mem::take(&mut c.releasing)
        {
            self.control_viewers(st, id);
        }
    }

    pub(crate) fn revoke_holder(&self, st: &mut State, instance: &str) {
        let ids: Vec<_> = st
            .reg
            .controls
            .keys()
            .copied()
            .filter(|id| st.reg.terminals.get(id).is_some_and(|t| t.holder.as_deref() == Some(instance)))
            .collect();
        if ids.is_empty() {
            return;
        }
        for id in ids {
            st.reg.controls.get_mut(&id).unwrap().revoke();
            self.control_viewers(st, id);
        }
        self.save(st);
    }
}

fn stamp(core: &Core, st: &State, id: u32, authority: bool) -> String {
    static BOOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let t = &st.reg.terminals[&id];
    let rev = st.gates.get(&id).map_or(0, |g| g.revision);
    hash(
        serde_json::to_vec(&(
            BOOT.get_or_init(crate::platform::random_hex),
            &core.info.id,
            id,
            t.created_ms,
            t.program_started_ms,
            t.pid,
            &t.holder,
            &t.scope,
            authority,
            (!authority).then_some((t.turn, t.status_ms, rev)),
            st.reg.controls.get(&id).map(|c| if authority { c.grant } else { c.generation }),
        ))
        .unwrap(),
    )
}

fn result(
    core: &Core,
    st: &State,
    id: u32,
    request: Option<&str>,
    replayed: bool,
    delivery: Option<Delivery>,
) -> ControlResult {
    let c = st.reg.controls.get(&id);
    let lookup = |key: &str| c?.history.get(key).map(|e| e.receipt.clone());
    ControlResult {
        mode: c.map_or("unmanaged", Control::mode).into(),
        state: stamp(core, st, id, false),
        authority: stamp(core, st, id, true),
        needs_context: c.is_some_and(|c| c.controller && (c.context.is_none() || st.guard_changed(id))),
        guarded: st.guarded(id),
        receipt_capacity: RECEIPT_CAPACITY,
        receipts_remaining: RECEIPT_CAPACITY.saturating_sub(c.map_or(0, |c| c.history.len())),
        build: option_env!("HC_CONTROL_PIN").unwrap_or("input-control-v1-dev").into(),
        receiver_configured: c.is_some_and(|c| c.receiver.is_some()),
        active: c.filter(|c| c.recovery.is_none()).and_then(|c| c.active.as_ref()).and_then(|a| lookup(&a.id)),
        recovery: c.and_then(|c| c.recovery.clone()),
        receipt: request.and_then(lookup),
        replayed,
        delivery,
    }
}

pub(super) async fn terminal_control(core: Ctx<'_>, p: ControlParams) -> Result<ControlResult, RpcError> {
    if core.conn.is_some() {
        return Err(restricted());
    }
    if p.guarded.is_some() && p.op != ControlOp::Resume {
        return Err(invalid());
    }
    let id = parse_id(&p.terminal).ok_or_else(invalid)?;
    let (reply, mut revision) = {
        let mut st = core.lock();
        not_stopping(&st)?;
        if !st.reg.terminals.contains_key(&id) {
            return Err(RpcError::new("not_found", "no such terminal", ""));
        }
        if st
            .reg
            .controls
            .get(&id)
            .and_then(|c| c.active.as_ref())
            .is_some_and(|a| !a.issued && a.expires_ms <= now_ms())
        {
            let c = st.reg.controls.get_mut(&id).unwrap();
            c.settle("expired", None);
            c.generation = c.generation.saturating_add(1);
            core.save(&st);
        }
        let reply = if p.op == ControlOp::Inspect {
            result(core, &st, id, p.target.as_deref(), false, None)
        } else {
            mutate(core, &mut st, id, p)?
        };
        (reply, st.reg.controls.get(&id).map(|c| c.generation))
    };
    // No delivery leaves this process until its one-shot claim is on disk.
    // Other calls and holder events can run while storage is flushing.
    // Never leak a payload after a concurrent revocation. A failed claim
    // before reply can be closed here because the body is still ours.
    for attempt in 0..4 {
        core.flush_saved().await?;
        let mut st = core.lock();
        if !st.reg.terminals.contains_key(&id) {
            return Err(stale());
        }
        let request = reply.receipt.as_ref().map(|r| r.request_id.as_str());
        let Some(d) = &reply.delivery else {
            // A newer receipt may not have crossed the registry writer yet.
            let latest = st.reg.controls.get(&id).map(|c| c.generation);
            if revision != latest {
                // Re-flush only the read. Never repeat the mutation. If a
                // grant keeps changing, force the caller to reconcile.
                if attempt == 3 {
                    return Err(stale());
                }
                revision = latest;
                continue;
            }
            core.release_flushed(&mut st, id, revision);
            return Ok(result(core, &st, id, request, reply.replayed, None));
        };
        if stamp(core, &st, id, false) == reply.state
            && !st.guard_changed(id)
            && now_ms() < d.expires_ms
            && st.link(id).is_some()
            && !st.killing.contains(&id)
            && !st.stopping
            && !core.restart.load(std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(reply);
        }
        if let Some(c) = st.reg.controls.get_mut(&id)
            && c.recovery.is_none()
            && c.active.as_ref().is_some_and(|a| a.id == d.id && a.issued)
        {
            c.settle("withheld", None);
            if let Some(entry) = request.and_then(|key| c.history.get_mut(key)) {
                entry.receipt.outcome = "withheld".into();
            }
            c.context = None;
            c.generation = c.generation.saturating_add(1);
            revision = Some(c.generation);
            c.releasing = !c.controller;
            core.save(&st);
        }
        break;
    }
    core.flush_saved().await?;
    core.release_flushed(&mut core.lock(), id, revision);
    Err(stale())
}

fn mutate(core: &Core, st: &mut State, id: u32, p: ControlParams) -> Result<ControlResult, RpcError> {
    use ControlOp::*;
    let request = p.request_id.as_deref().filter(|k| id_ok(k)).ok_or_else(invalid)?;
    let digest = hash(serde_json::to_vec(&p).unwrap());
    if let Some(saved) = st.reg.controls.get(&id).and_then(|c| c.history.get(request)) {
        if saved.digest != digest {
            return Err(RpcError::new("conflict", "control request ID reused with different fields", ""));
        }
        return Ok(result(core, st, id, Some(request), true, None));
    }
    if st.reg.controls.get(&id).is_some_and(|c| c.recovery.is_some() || c.releasing) {
        return Err(restricted());
    }
    if p.op != Recover && (p.confirm_receiver_retired.is_some() || p.confirm_no_pending_effects.is_some()) {
        return Err(invalid());
    }
    let matches = |authority| p.if_state.as_deref() == Some(&stamp(core, st, id, authority));
    let current = match p.op {
        Recover => matches(true),
        Pause => matches(true) || matches(false),
        _ => matches(false),
    };
    if !current {
        return Err(stale());
    }
    let t = &st.reg.terminals[&id];
    let settling = matches!(p.op, Finish | Reconcile | Pause);
    if !settling
        && (!t.is_live()
            || t.reason.is_some()
            || t.pid.is_none()
            || st.link(id).is_none()
            || st.killing.contains(&id)
            || st.pending.contains_key(&id))
    {
        return Err(stale());
    }
    let gate = st.gates.get(&id);
    let rev = gate.map_or(0, |g| g.revision);
    let draft = gate.is_some_and(|g| g.draft_pending());
    let busy = gate.is_some_and(|g| g.in_flight()) || st.stitching.contains(&id);
    let was_observing = st.observing(id);
    let drifted = st.guard_changed(id);
    let status = t.status.as_ref().map(|s| s.state.as_str());
    let nested = !t.records.is_empty();
    let mut delivery = None;
    if p.op == Enroll {
        if busy || t.rm || t.die_with_parent || st.protected(id) || t.template.is_some() {
            return Err(restricted());
        }
        let c = Control::new(p.key.as_deref().ok_or_else(invalid)?, p.receiver_hash.clone())?;
        c.check_new(st)?;
        st.reg.controls.insert(id, c);
        st.afar_notes.remove(&id);
    }
    let c = st.reg.controls.get_mut(&id).ok_or_else(restricted)?;
    c.verify(&p)?;
    if drifted && matches!(p.op, Offer | Take) {
        return Err(stale());
    }
    // Never evict tombstones to admit another operation. Leave room to return control.
    if c.history.len() >= RECEIPT_CAPACITY && !matches!(p.op, Pause | Cancel | Finish | Reconcile | Recover) {
        return Err(RpcError::new("control_full", "control history full", "pause and retain evidence"));
    }
    let outcome = match p.op {
        Inspect => unreachable!(),
        Enroll => "enrolled",
        Resume => {
            // During startup the user may already see a dialog before the
            // first status report. Keep the interactive channel open.
            if p.guarded == Some(true) && (nested || !matches!(status, Some("idle" | "done" | "working"))) {
                return Err(restricted());
            }
            if c.active.is_some() || (c.context.is_some() && !drifted) || busy || draft || status == Some("blocked") {
                return Err(restricted());
            }
            let context = p.context.as_deref().filter(|s| hex(s)).ok_or_else(invalid)?;
            c.grant = c.grant.saturating_add(1);
            c.controller = true;
            c.context = Some(context.into());
            c.guard = p.guarded.unwrap_or(false).then(|| grant_sample(t, rev));
            "resumed"
        }
        Pause => {
            if !c.controller {
                return Err(stale());
            }
            c.revoke();
            if c.observing() { "revoking" } else { "paused" }
        }
        Offer => {
            if !c.matching_context(&p) || c.active.is_some() || busy || draft {
                return Err(restricted());
            }
            let kind = p.kind.as_deref().ok_or_else(invalid)?;
            match kind {
                "prompt"
                    if p.intent.is_none()
                        && p.text
                            .as_ref()
                            .is_some_and(|s| !s.trim().is_empty() && s.len() <= 32768 && !s.contains('\0')) => {}
                "interrupt" if p.text.is_none() && p.intent.as_deref().is_some_and(hex) => {}
                _ => return Err(invalid()),
            }
            let turn = p
                .turn
                .as_ref()
                .filter(|s| !s.is_empty() && s.len() <= 128 && s.is_ascii() && !s.chars().any(char::is_control))
                .ok_or_else(invalid)?;
            let now = now_ms();
            let expires_ms = p.expires_ms.filter(|t| *t > now && *t - now <= 60_000).ok_or_else(invalid)?;
            c.active = Some(Ticket {
                id: request.into(),
                kind: kind.into(),
                intent: p.intent,
                turn: turn.clone(),
                expires_ms,
                revision: rev,
                issued: false,
                text: p.text,
            });
            "pending"
        }
        Cancel => {
            let target = p.target.as_deref().filter(|s| id_ok(s) && *s != request).ok_or_else(invalid)?;
            if c.history.contains_key(target) {
                if c.current(&p)?.issued {
                    return Err(stale());
                }
                c.settle("cancelled", None);
            } else {
                // Even a packet arriving after successful cancellation cannot
                // introduce this ID. Never make space by evicting receipts.
                if c.history.len() >= RECEIPT_CAPACITY - 1 {
                    return Err(restricted());
                }
                let receipt = ControlReceipt { request_id: target.into(), outcome: "cancelled".into(), proof: None };
                c.history.insert(target.into(), Entry { digest: String::new(), receipt });
            }
            "cancelled"
        }
        Take => {
            let a = c.current(&p)?;
            let ready = match a.kind.as_str() {
                "prompt" => matches!(status, Some("idle" | "done")),
                "interrupt" => status == Some("working"),
                _ => false,
            };
            if a.issued
                || !c.matching_context(&p)
                || p.turn.as_ref() != Some(&a.turn)
                || a.revision != rev
                || a.expires_ms <= now_ms()
                || !ready
                || nested
                || busy
                || draft
            {
                return Err(restricted());
            }
            let a = c.active.as_mut().unwrap();
            a.issued = true;
            delivery = Some(Delivery {
                id: a.id.clone(),
                kind: a.kind.clone(),
                intent: a.intent.clone(),
                turn: a.turn.clone(),
                context: c.context.clone().unwrap(),
                text: a.text.take(),
                expires_ms: a.expires_ms,
            });
            c.history.get_mut(&a.id).unwrap().receipt.outcome = "issued".into();
            "issued"
        }
        Recover => {
            // Never infer safety from elapsed time. A direct operator must first
            // revoke, then attest retirement against this exact issued operation.
            if c.controller || !c.current(&p)?.issued || busy {
                return Err(restricted());
            }
            if p.confirm_receiver_retired != Some(true)
                || p.confirm_no_pending_effects != Some(true)
                || p.key.is_some()
                || p.receiver_hash.is_some()
                || p.context.is_some()
                || p.kind.is_some()
                || p.intent.is_some()
                || p.turn.is_some()
                || p.text.is_some()
                || p.expires_ms.is_some()
                || p.outcome.is_some()
                || p.proof.is_some()
            {
                return Err(invalid());
            }
            c.revoke();
            c.receiver = None;
            c.recovery = Some(Recovery {
                request_id: request.into(),
                target: p.target.ok_or_else(invalid)?,
                authority: p.if_state.ok_or_else(invalid)?,
                confirmed_ms: now_ms(),
                outcome: "delivery_unknown".into(),
            });
            "delivery_unknown"
        }
        Finish | Reconcile => {
            let a = c.current(&p)?;
            if !a.issued || p.op == Reconcile && c.controller {
                return Err(stale());
            }
            let proof = p.proof.as_ref().filter(|s| hex(s)).ok_or_else(invalid)?;
            let final_state = match p.outcome.as_deref() {
                Some("accepted") if a.kind == "prompt" => "accepted",
                Some("aborted") if a.kind == "interrupt" => "aborted",
                Some("refused") => "refused",
                _ => return Err(invalid()),
            };
            c.settle(final_state, Some(proof.clone()));
            // One reconciliation authorizes one issued operation only.
            c.context = None;
            final_state
        }
    };
    c.generation = c.generation.saturating_add(1);
    let receipt = ControlReceipt {
        request_id: request.into(),
        outcome: outcome.into(),
        proof: if matches!(p.op, Finish | Reconcile) { p.proof } else { None },
    };
    c.history.insert(request.into(), Entry { digest, receipt });
    if was_observing && !c.observing() {
        c.releasing = true;
    } else if !was_observing && c.observing() {
        core.control_viewers(st, id);
    }
    core.save(st);
    core.changed.notify_waiters();
    Ok(result(core, st, id, Some(request), false, delivery))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_guard_keeps_the_rc2_resume_receipt_digest() {
        let params: ControlParams = serde_json::from_value(serde_json::json!({
            "terminal":"t1","op":"resume","if_state":"d".repeat(64),"request_id":"resume-01",
            "key":"a".repeat(64),"context":"c".repeat(64)
        }))
        .unwrap();
        assert_eq!(
            hash(serde_json::to_vec(&params).unwrap()),
            "f0360403e85f35820a1fe05f78bf61416a186d744ee0888aced1d1228c6d9268"
        );
    }
}
