# Edge Open Requests (v0.7, owner: Sonosy)

Remaining open items from Security A (`edge/`, `registry/`) for teammates.
*(All Phase 0–2 handoffs, automated Phase 3 integration tests, and live
`decoy-host` checks — `golden-base` rebuild, `Q1` password injection + `sudo`,
`backup` SSH login, real Flask decoy portal, and Redis → `observability.ingest`
— have passed.)*

---

## Security B (`@Toxkay`)

- **Compose wiring:** add `registry`, `edge-web`, and `edge-ssh` services to
  `docker-compose.yml` using `registry/Dockerfile` and `edge/Dockerfile` when
  ready for full-stack Compose runs.

## Security D (`@karim-abdelaziz412`)

- **Full-stack red-team replay:** run joint front-door red-team checks
  alongside `edge/tests/test_redteam.py` during Phase 3/4 demo testing.

## AI (`@xelafares`)

- **Live `brain_error` check:** verify `edge/brain_guard.py` cleanly terminates
  active sessions against the running `brain` container in Compose
  (`BRAIN_HEALTH_URL=http://brain:8100/health`).

## Team-Wide (Phase 3 Exit)

- **Confirm demo timeouts in `edge/gate.yaml`:** currently `idle_timeout_s: 900`
  (15 min), `hard_cap_s: 7200` (2 hr), `bait_fixed_hard_cap_s: 1800` (30 min).
- **Demo rehearsal:** run the full end-to-end demo script twice in a row.
