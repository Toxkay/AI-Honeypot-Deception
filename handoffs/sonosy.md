# Sonosy (Abdelrahman Sonosy) — Security A: Edge & Identity

Owns: `edge/`, `registry/`  
Last updated: **2026-12-29**  
Status: **Phase 2 complete + Phase 3 automated & live VM integration verified** (65 passed, 1 skipped; 7/7 live `decoy-host` checks passed).

---

## Updates & Handoffs

### For B — Karen (`controller/`, `deploy/`)
- **All 3 open items from `handoffs/toxkay.md` resolved:**
  - **`Q1` (`credentials` on `POST /allocate`) wired & verified live:** `edge/gate.py` (`HttpControllerAllocator` + `Gate.evaluate`, PR #28) forwards per-session credentials on `POST /allocate`. Verified live on `decoy-host`: `GET /.env` → SSH `deploy` → `sudo -S id` returned `uid=0(root)`.
  - **Joint Phase 1/3 check passed live on `decoy-host`:** bait-pair `backup` (`whoami=backup`, `pwd=/home/backup`) and generated `deploy` SSH logins reached real Incus containers, with 40 events ingested into `sessions.db` and 0 dead letters; pre-auth scans, failed logins, and `GET /.env` allocated nothing.
  - **`golden-base` synced locally:** rebuilt directly from `deploy/REBUILD.md` (`a57171f779b6`), so no `golden-base.tar.gz` export is needed unless future image changes aren't scripted in `REBUILD.md`.
- **Container packaging added (PR #30):** `edge/Dockerfile` (`:2222`/`:8080`, defaults to `edge.web_proxy`; override command with `["python", "-m", "edge.ssh_proxy"]` for SSH) and `registry/Dockerfile` (`:8001`), matching `observability/Dockerfile`.

### For C — Mahmoud (`decoy/`)
- **Byte-identical assets synced (PR #28):** copied `login.html`, `404.html`, `env.tmpl` (from `decoy/image/.env.template`), `robots.txt`, `static/style.css`, and `static/logo.svg` into `edge/templates/` with automated parity check (`test_edge_templates_match_decoy_bytes`).
- **SSH-only generated `deploy` & login leak fix (PR #29):** restricted `generated_credentials.doors` to `[ssh]` in `edge/gate.yaml` and `registry/policy.py`, and updated `edge/web_proxy.py` so upstream `POST /login >= 400` does not persist a session, set `vessara_edge_sid`, or leak a container.
- **Live Web proxy ↔ real Flask decoy portal verified:** `admin`/`admin123` → `302 -> /`; `200` on `/`, `/customers?q=acme`, `/orders`, `/invoices`, `/admin`; `/logout` destroys container cleanly on `decoy-host`.

### For D — Karim (`common/`, `observability/`, `eval/`)
- **Plaintext password stripped from `ssh_auth_attempt` (PR #29):** verified absent in both unit tests and live `sessions.db`.
- **Phase 3 red-team & integration suites added (PR #30):** `edge/tests/test_redteam.py` (7 front-door scenarios) and `edge/tests/test_integration_phase3.py`.
- **Automated + live Redis → `observability.ingest` verified:** 0 dead letters, `seen_ledger` populated (`web_page`, `ssh_listed`, `ssh_read`), `cred-<identity_id>` registered in `honeytokens`, and alerts raised on generated credential login (40 live events, 6 alerts on `decoy-host`).

### For AI — Fares (`brain/`)
- **`edge/brain_guard.py` verified against real `brain.api.create_app` (PR #30):** `test_brain_guard_terminates_active_sessions_when_real_brain_api_unhealthy` confirms active SSH & Web sessions stay alive while `GET /health` returns `200 OK` and tear down cleanly with `session_ended(reason="brain_error")` on `503`.

---

## Open Requests

### B — Karen (`controller/`, `deploy/`)
- [ ] Add `registry`, `edge-web`, and `edge-ssh` services to `docker-compose.yml` using `registry/Dockerfile` and `edge/Dockerfile` when ready for full-stack Compose runs.

### D — Karim (`common/`, `observability/`, `eval/`)
- [ ] Coordinate joint full-stack red-team replay alongside `edge/tests/test_redteam.py` during Phase 3/4 demo testing.

### AI — Fares (`brain/`)
- [ ] Run live `brain_error` teardown check against the running `brain` container in Compose (`BRAIN_HEALTH_URL=http://brain:8100/health`).

### Team-Wide (Phase 3 Exit)
- [ ] Confirm final demo timeouts in `edge/gate.yaml` (currently `idle_timeout_s: 900`, `hard_cap_s: 7200`, `bait_fixed_hard_cap_s: 1800`).
- [ ] Rehearse the full end-to-end demo script twice in a row.
