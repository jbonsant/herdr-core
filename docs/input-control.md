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
| draining | Observation only | Authority revoked. Confirm the issued operation's disposition before releasing input. |

On the owning machine, `hc control t1` inspects an existing Core. `hc control t1 --pause` revokes through the same socket. Both support `--json`. No key is needed for a direct operator to pause. Check the returned mode and active receipt. A zero CLI exit status can accompany draining. **Wait for human mode before typing.** The owner retires previously restricted channels with CLOSE reason `input_authority_changed`. Only a fresh interactive attach regains input. Explicit observers continue. Clear any viewer-side composition or pending paste first. A relay's resumed interactive attachment is refused on protected terminals so that stale frames cannot cross the boundary.

Throughout protection, ordinary send (including force), keys, key-based interruption, automatic notes and scroll-driven history capture cannot write. Screen and status observation remain available. Killing is refused while the viewer is fenced. Ordinary human-mode pane closure can still terminate a process. Keep lifecycle privileges away from automation.

## terminal.control

Supply `terminal` as an exact local address, such as `t1`, and `op`. Mutations also require `request_id` (8–96 ASCII letters, digits or `._:-`) and `if_state` from the latest inspection's `state`. For pause prefer the separate `authority` stamp, which survives progress and claim changes within the grant. All changes except pause require the operator key, with take and finish reserved for the application key.

| op | Additional fields | Semantics |
|---|---|---|
| inspect | optional target | Return current mode, stamps, build, receiver configuration and active operation. Look up a historical receipt by target. |
| enroll | key, optional receiver_hash | Protect the live terminal in place. |
| resume | key, context | Grant after explicit delegation and independent context reconciliation. Context is the caller's SHA-256 over the exact application binding and current intent. A known draft or reported block vetoes the grant. |
| offer | key, context, kind, turn, expires_ms, text or intent | Use the current grant. A prompt needs nonempty text up to 32 KiB. An interrupt carries only the digest of a verified explicit instruction as intent. The application turn is opaque. The absolute deadline must be within 60 seconds. |
| cancel | key, target | Cancel a pending offer or reserve a tombstone before it arrives. Never withdraw an issued offer. |
| take | receiver key, target, context, turn | Atomically consume one matching offer, subject to observed state. Only the first response can carry delivery. A receiver must reject expired, revoked, misbound, unsafe or unverifiable work before any effect. |
| pause | no key | Revoke the grant, cancel unissued work, hold human input while an issue is unresolved. |
| finish | receiver key, target, outcome, proof | Report verified application acceptance, refusal without effect or actual targeted abort. A completed handoff consumes the context. The controller stays active with needs_context until explicitly rearmed or paused. |
| reconcile | operator key, target, outcome, proof | Only while draining, after independently proving the final disposition and ruling out any late effect. |

The three final evidence outcomes are `accepted` (prompt), `aborted` (interrupt) and `refused` (either). Proof is a SHA-256 reference to private evidence. Core records the caller's attestation. It cannot verify an application's internal state, interpret a turn ID, certify consent, or infer success from a call return. Require a receiver that performs the final compare and applies the effect as one operation. Bind the program incarnation, conversation, effective permissions, main turn, input revision and deadline. Reject pending human work, dialogs and ambiguous child effects. No key strokes or fallback injection are provided.

An exact request replay returns the current mode and stored receipt without another effect or payload. Changed reuse conflicts. Look up the **offer ID** for its latest outcome, separately from request history. A take reserves `issued` before transmission. A concurrent veto while the payload is still local can yield `withheld`. A lost response, failed save or disconnect can leave an unresolved issue. Never retry with a new ID. Stale results require fresh inspection. Successful cancellation is durable. An unknown key alone proves nothing.

The private registry retains key hashes, offer metadata, request digests and receipts. Prompt bodies exist only in memory. History is bounded to 4,096 regular entries per retained terminal with room for revocation and settlement. Do not purge unresolved records. Archive settled history before removal. Network disconnects preserve the current mode. Restart, program loss or holder link failure revokes the grant, cancels unissued work and preserves any unresolved issue as draining. Old stamps expire. Verify program continuity before granting again. Never run a stock or older writer on protected state.

## Maintenance

Based on upstream v0.1.23 at `d21484342a1431b018f41e753b328ad049983649`. Use the pinned submodule, Rust 1.94.1 and Zig 0.16.0. Build on Apple Silicon with `scripts/build-control-macos.sh`. Use an isolated profile and the absolute executable. A pinned build refuses CLI self-update, remote install and machine update. Its package and handshake versions remain compatible with the release. Verify the custom identifier from server.status installed_by and terminal.control build as well as the binary hash. External replacement must be disabled separately.

For upstream reconciliation, recreate this patch series on the selected verified tag. Review every holder write, attachment, relay, recovery, retention and update path. Regenerate the schema and command reference using the repository instructions. Run the normal tests unpinned in a separate cache from pinned qualification. Run all four control suites on the pinned build. Test viewer reattachment, status, authorization and restart with the intended client before deployment. Roll back by revoking grants, draining and archiving protected runs, then starting a qualified official release with separate state. Never hand live protected sessions to an unaware binary.
