# Transaction 004 — Isolated server lifecycle

Scope: test fixture only; no operating system service privileges, arbitrary shell, external target or production enrollment. The actual fixed nonprivileged heartbeat child is bound to one registered server UUID and stops upon parent exit. Application and database target categories remain diagnostic only.

- Separate scoped native owner preview, approve, execute commands; exact digest includes actor, device, client, org, event, action, target, before-state and expiry.
- Exact new approval with fresh step-up; stale preview and changed target state denied or failed safely. Stable operation IDs; replay returns recorded terminal result without re-executing.
- SQLite WAL with synchronous FULL and transactional audit before executing, completion or failure. Restore prior child state on failure where possible; interrupted execution marked unknown, never retried automatically. Fixture ledger survives test service ledger reopen, but disposable fixture directory is not production persistence.
- Actual packaged HTTPS fixture validates stop/start/restart, target status, exact replay, invalid action/target, cross-client approval and digest mismatch; deterministic isolated worker tests cover expiration, drift, failure rollback and interrupted execution audit.
- Foundation dev.20 exact pin retained. Native clients, real host adapter, official signing, hardware validation and production approval remain pending. No GitHub Actions.

Rollback: return to reviewed dev.3 commit and rebuild with same exact Foundation pin. This fixture creates no production data or privilege.
