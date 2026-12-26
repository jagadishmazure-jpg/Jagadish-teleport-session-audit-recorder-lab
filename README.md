# Teleport Session Audit Recorder Lab

By Aventure Cloud.

> **Fictional, offline simulation.** Every user, host, credential, and
> resource here is invented. This lab simulates one idea inspired by
> identity-based infrastructure access (the problem space Teleport works
> in). It is **not** Teleport, does not use Teleport code or APIs, does not
> connect to any real system, and is **not production software**. Nothing
> is deployed.

## Recruiter summary

Privileged sessions should be recorded so 'who did what' is answerable later, and the record should resist quiet editing. This lab simulates a session recorder whose entries form a SHA-256 hash chain: tampering with, deleting, or reordering an entry breaks verification, and secrets are redacted before they are written.

Proof from a real local run: **20 tests pass**, the demo exits 0, and the
evaluation gate prints `EVALUATION GATE: PASS`. These are regression
checks on synthetic scenarios, not real-world performance or security
claims.

## How it works

1. `start_session` opens a named session for a named actor; recording without an open session is refused.
2. `record` redacts secret-looking values, then appends an entry chained to the previous entry's hash.
3. `verify` recomputes sequence, linkage, and hashes; any edit, deletion, or reorder fails with the broken position.

## Security gates tested (bypass / reject / absent)

- Tampered entry detail detected by hash recomputation (bypass attempt).
- Deleted middle entry and reordered entries both break verification.
- Recording to an absent or closed session refused; absent actor refused.
- Secret-looking values (password/token/secret) redacted on write, never stored raw.
- Duplicate active session id refused, so two actors cannot share one record.
- Empty chain verifies as empty, but no session means no recording path at all.

Every gate is tested three ways where it applies: the allowed path, a
rejected path, an absent/missing input path, and a bypass attempt (for
example tampering, casing tricks, self-approval, or a claimed approval
flag that the code deliberately ignores).

## How to run

Offline, Python standard library only, no network, no deployment:

```bash
python3 -m pytest -q                 # 20 tests
python3 scripts/demo.py              # end-to-end fictional scenario
python3 scripts/evaluation_gate.py   # prints EVALUATION GATE: PASS
```

Requires Python 3.11+ and pytest for the tests. The lab code itself has
zero third-party dependencies.

## Honest limits

- Simulation, not production: in-memory state only, no persistence, no
  network, no real cryptography, no real identity provider.
- A hash chain detects edits only if the head hash is anchored somewhere the editor cannot reach; here it is all in one process, so this is tamper-evidence teaching, not a WORM audit store.
- A green test suite here proves the simulated rules behave as written;
  it does not prove any real deployment is secure.

## Built vs planned

| Item | Status |
| --- | --- |
| Simulated core logic with fail-closed gates | Built |
| 20 tests (allowed / reject / absent / bypass) | Built |
| Demo script and evaluation gate script | Built |
| Real Teleport / IdP / cloud integration | Planned, not built |
| Persistence, networking, production hardening | Planned, not built |
