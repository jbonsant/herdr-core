# Optional input control v1

This branch adds cooperative input ownership to protocol generation 1. Ordinary terminals retain the existing behavior. Enrolled terminals stay protected for their lifetime. No viewer changes or new transport are required. The feature controls input paths inside this Core, within the existing [account trust boundary](security.md). A client with arbitrary machine execution, file, attach or service privileges is a trusted operator. Give automation a constrained adapter. Do not expose raw Core access.

## Before use

Verify the owning server's ID, generation, `hello.features` entry `input_control_v1`, both methods and the current [schema](../schema/hc.openrpc.json). Connect directly to the owner in plain mode. A trusted SSH connection carrying the owner's byte stream also has owner privileges. Framed clients and machine-qualified addresses cannot use these control methods. Preserve independent process, project and application identity. A terminal ID is local to one Core.

- `terminal.run_protected` takes a nested `run` with direct argv and `no_parent=true`, plus `key` and optional `receiver_hash` at the top level. No template, shell line, remote selector, parent or immediate removal. The program starts human-directed. Use a fresh 32-byte random operator key encoded as 64 lowercase hex characters. Keep it outside arguments, environment, labels and logs. Reusing a key on a retained terminal conflicts. Retain independent launch reservations and reconcile every uncertain spawn before acting. Expired or removed terminal history cannot deduplicate launches.
- To protect an existing independent terminal, first rule out earlier automation, outstanding input and pending viewer work. Inspect and enroll with the key. Enrollment refuses active typing by Core, template, automatic removal and dependent lifetimes. Enrollment cannot recall bytes a previous writer already sent to a holder or an editor. Prefer protected launch.
- Leave `receiver_hash` absent unless the application enforces its own final checks. This permanently disables payload handoff for that terminal. If enabled, give the application a distinct single-terminal key, provisioned privately. Supply only the lowercase SHA-256 of its ASCII hex encoding at enrollment. No automatic issuance happens at any time.

## Modes

| Current mode | Viewer behavior | Control behavior |
|---|---|---|
| unmanaged | Unchanged | Inspect or enroll |
| human | Direct, unmodified viewer input | No programmatic typing. A verified operator may explicitly grant control. |
| controller | Existing and new interactive streams become observers. Output continues. Input is dropped without acknowledgment. | One pending or issued application operation at a time. Pause can revoke even during claim. |
| draining | Observation only | Authority revoked. Reconcile the issued operation or use the exceptional recovery procedure below. |
| human_only | Only fresh viewer attachments may type. | Permanent for this terminal. Delivery remains unknown, all further automation is denied and the record is retained. |

On the owning machine, `hc control t1` inspects an existing Core. `hc control t1 --pause` revokes through the same socket. Both support `--json`. No key is needed for a direct operator to pause. Check the returned mode and active receipt. A zero CLI exit status can accompany draining. **Wait for a confirmed human or human_only mode and a fresh attachment before typing.** The owner retires previously restricted channels with CLOSE reason `input_authority_changed`. Only a fresh interactive attach regains input. Explicit observers continue. Clear any viewer-side composition or pending paste first. A relay's resumed interactive attachment is refused on protected terminals so that stale frames cannot cross the boundary.

Throughout protection, ordinary send (including force), keys, key-based interruption, automatic notes and scroll-driven history capture cannot write. Screen and status observation remain available. Killing is refused while the viewer is fenced. Ordinary human-mode pane closure can still terminate a process. Keep lifecycle privileges away from automation.

## Optional binding at resume

Require `input_control_guarded_v1` in the owning Core's hello features before using this contract. Supply `"guarded": true` only on `resume`. Omitting the field or specifying false selects the original behavior for that grant. Include it on every new grant that needs protection. An exact replay of an older request cannot grant new authority.

1. Verify the live application, conversation and foreground process first. A guarded grant requires an observed idle, done or working status and no nested records. A missing report at startup leaves the human channel open. Inspect the current state, reconcile context, then resume. Confirm `mode=controller`, `guarded=true`, `needs_context=false` and no active operation. A first foreground sample arriving after resume can invalidate the grant.
2. Supply that same context digest at offer and take, with the current `if_state` for each. Core compares the grant's program identity, observed foreground, turn, status timestamp and input/report revision. A fresh inspection cannot erase intervening activity. Core checks again after saving the one-shot claim and before returning the payload.
3. Treat `control_stale` or `needs_context=true` as a stop. A repeated status report, nested status, completed intervening turn or nonempty DATA on a restricted interactive channel can invalidate the sample. That DATA is discarded, including mouse input or terminal replies carried as legacy DATA. Explicit observers and tagged automatic replies remain unable to write and do not invalidate the sample.
4. Pause remains available with the grant's authority stamp. A pending offer can be cancelled using its exact ID and current state. Cancellation or expiry of that offer consumes the guarded context. Reserving an unrelated cancellation ID does not. To continue after drift or consumption, reconcile again and explicitly resume with a new request ID and `guarded=true`. Resolve any active operation first. An issued operation still requires settlement or the separate human recovery procedure.

`guarded` describes the grant's policy even while its context needs refresh. It clears on revocation. This check covers only observations that reached Core. A receiver must still enforce application identity, editor and permission checks atomically at acceptance. A pending prompt authorized while working cannot cross a turn boundary on the original guarded grant.

## Human recovery after receiver failure

First use `hc control t1 --pause` on the owning machine. It works without a hub. If the mode is `draining`, the receiver may already hold a request. Keep monitoring. Prefer a verified receiver finish or independent reconciliation. **An expired deadline, silence, a disconnected hub, a missing process or an empty editor cannot authorize release.**

If the historical outcome cannot be established, a human operator can permanently retire automation for this terminal. Use this path only when both facts are independently established.

1. The receiver has been retired and cannot return with the old request. Include independent restart and recovery mechanisms.
2. No queued, buffered or delayed effect can still occur, including one already passed to the application. Clear any pending viewer composition, paste or transfer. If either condition is uncertain, keep the fence.

Require `input_control_recovery_v1` in the owning server's hello features. Verify the exact Core, terminal, process and conversation. Inspect with `hc control t1 --json` and confirm `mode` is `draining`. Use the returned `active.request_id` (issued offer) and post-pause `authority` together. For example, with the verified values assigned to the two shell variables, the operator can deliberately request recovery.

```sh
hc control t1 --recover "$OFFER_ID" --authority "$AUTHORITY" --confirm-receiver-retired --confirm-no-pending-effects
```

The two confirmations are operator attestations. Core cannot independently see the application's pending work. The trust boundary is the owning account's direct plain connection, including a trusted operator using SSH. The flags do not authenticate a physical human. Never give automation this recovery path. A stale stamp, changed target or resolved request needs a new inspection. Never substitute a fresh stamp automatically.

Verify `human_only`, the matching `recovery.target`, and `recovery.outcome` equal to `delivery_unknown`. Reattach, verify what happened and check the current prompt before typing. No text, interrupt or permission response is sent by recovery. Prior offer and claim receipts remain `issued` as historical observations. The separate recovery record retains the authority stamp, time and recovery request ID. A late finish, reconcile, resume or new offer is refused, including after restart. Exact request replays can only read old receipts. The unresolved record is excluded from automatic pruning and explicit terminal removal.

Core keeps viewer input fenced during a pause or settlement that would release input and during recovery until the registry write is confirmed. If the save fails, correct the storage problem and inspect again. A successful read of the same saved generation can complete a pending release. Never infer safety from the absence of a reply.

## terminal.control

Supply `terminal` as an exact local address, such as `t1`, and `op`. Mutations also require `request_id` (8–96 ASCII letters, digits or `._:-`) and `if_state` from the latest inspection's `state`. For pause prefer the separate `authority` stamp, which survives progress and claim changes within the grant. Recovery requires the exact post-pause `authority` as `if_state`. All changes except pause and recovery require the operator key, with take and finish reserved for the application key.

| op | Additional fields | Semantics |
|---|---|---|
| inspect | optional target | Return current mode, stamps, build, receiver configuration and active operation. Look up a historical receipt by target. Read the separate recovery record, if present. |
| enroll | key, optional receiver_hash | Protect the live terminal in place. |
| resume | key, context, optional guarded | Grant after explicit delegation and independent context reconciliation. Context is the caller's SHA-256 over the exact application binding and current intent. A known draft or reported block vetoes the grant. |
| offer | key, context, kind, turn, expires_ms, text or intent | Use the current grant. A prompt needs nonempty text up to 32 KiB. An interrupt carries only the digest of a verified explicit instruction as intent. The application turn is opaque. The absolute deadline must be within 60 seconds. |
| cancel | key, target | Cancel a pending offer or reserve a tombstone before it arrives. Never withdraw an issued offer. |
| take | receiver key, target, context, turn | Atomically consume one matching offer, subject to observed state. Only the first response can carry delivery. A receiver must reject expired, revoked, misbound, unsafe or unverifiable work before any effect. |
| pause | no key | Revoke the grant, cancel unissued work, hold human input while an issue is unresolved. |
| finish | receiver key, target, outcome, proof | Report verified application acceptance, refusal without effect or actual targeted abort. A completed handoff consumes the context. The controller stays active with needs_context until explicitly rearmed or paused. |
| reconcile | operator key, target, outcome, proof | Only while draining, after independently proving the final disposition and ruling out any late effect. |
| recover | target, confirm_receiver_retired=true, confirm_no_pending_effects=true | Direct operator only, with no key or assertion of success. Requires a live draining terminal and permanently disables automation while preserving unknown delivery. |

The three final evidence outcomes are `accepted` (prompt), `aborted` (interrupt) and `refused` (either). Proof is a SHA-256 reference to private evidence. Core records the caller's attestation. It cannot verify an application's internal state, interpret a turn ID, certify consent, or infer success from a call return. Require a receiver that performs the final compare and applies the effect as one operation. Bind the program incarnation, conversation, effective permissions, main turn, input revision and deadline. Reject pending human work, dialogs and ambiguous child effects. No key strokes or fallback injection are provided.

An exact request replay returns the current mode and stored receipt without another effect or payload. Changed reuse conflicts. Look up the **offer ID** for its latest outcome, separately from request history. A take reserves `issued` before transmission. A concurrent veto while the payload is still local can yield `withheld`. A lost response, failed save or disconnect can leave an unresolved issue. Never retry with a new ID. Stale results require fresh inspection. Successful cancellation is durable. An unknown key alone proves nothing.

The private registry retains key hashes, offer metadata, request digests and receipts. Prompt bodies exist only in memory. Inspection exposes `receipt_capacity` (4,096 regular entries) and `receipts_remaining` per terminal. A cancellation recorded ahead of the offer needs two entries. Replays consume none. At zero, ordinary admission stops while revocation, cancellation of existing work, settlement and recovery remain available. Do not purge unresolved records. Archive settled history before removal. Network disconnects preserve the current mode. Restart, program loss or holder link failure revokes the grant, cancels unissued work and preserves any unresolved issue as draining unless the terminal is already permanently human_only. Old stamps expire. Verify program continuity before granting again. Never run a stock or older writer on protected state.

## Maintenance

Based on upstream v0.1.23 at `d21484342a1431b018f41e753b328ad049983649`. Use the pinned submodule, Rust 1.94.1 and Zig 0.16.0. Build on Apple Silicon with `scripts/build-control-macos.sh`. Use an isolated profile and the absolute executable. A pinned build refuses CLI self-update, remote install and machine update. Its package and handshake versions remain compatible with the release. Verify the custom identifier from server.status installed_by and terminal.control build as well as the binary hash. External replacement must be disabled separately.

For upstream reconciliation, recreate this patch series on the selected verified tag. Review every holder write, attachment, relay, recovery, retention and update path. Regenerate the schema and command reference using the repository instructions. Run the normal tests unpinned in a separate cache from pinned qualification. Run all four control suites on the pinned build. Test viewer reattachment, status, authorization and restart with the intended client before deployment. Roll back by revoking grants, draining and archiving protected runs, then starting a qualified official release with separate state. Never hand live protected sessions to an unaware binary.
