# Edge Open Requests & Handoff Status (v0.4, owner: Sonosy)

Integration status and open requests from Security A (`edge/`, `registry/`) to
Security D (`common/`, `observability/`), Security C (`decoy/`), Security B
(`controller/`), and AI (`brain/`).

---

## 1. Security D (`@karim-abdelaziz412`) — Events & Seen-Ledger

Reference: `common/events.py`, `common/EVENTS.md`, and `observability/`.

### Resolved (Phase 0–2 Complete on `main`)

- **Five Edge `EventType`s added and wired:** `session_started`,
  `session_ended`, `gate_decision`, `capacity_denied`, `ip_blocked` (`9df5855`).
- **`common/EVENTS.md` (`ae60315`, `a7ca97e`) finalized:**
  - `ssh_auth_attempt` vs `gate_decision` distinction and optional `cwd`
    documented.
  - All Phase 2 additive Tier 0 optional `payload` keys (`hassh`,
    `client_version`, `offered_pubkey_fingerprints`, `likely_bot`,
    `is_returner`, `mode`, `interval_ms`, `tls_fingerprint`) confirmed.
  - Pre-auth probes and redirects intentionally keeping `identity_id: null`
    confirmed.
- **PRs #20–#23 (`observability/`) compatibility verified:**
  - `observability/ingest.py` reads Redis Stream `events` field `"data"` via
    `common.events.Event`, matching `edge/events.py`.
  - `observability/seen.py` reads `method`, `path`, `query`, `status_code`,
    `redirect_location` on `web_request`, and `command` (optional `cwd`) on
    `ssh_command`.
  - `ingest` automatically registers generated `/.env` credentials from
    `credential_issued` and raises an alert when `gate_decision` allows a
    `generated` credential.

### Remaining (Phase 3/4 Joint Verification)

- Live Redis → `observability/ingest.py` (`sessions.db`) check alongside Edge's
  front-door red-team suite (`edge/tests/test_redteam.py`).

---

## 2. Security C (`@El-basel`) — Byte-Identical Templates & Decoy Auth

Reference: `decoy/app/routes.md`, `decoy/app/app.py`, and
`decoy/universe/company.json`.

### Resolved (Phase 0–2 Complete on `main`)

- **PR #19 (`feat/phase1-decoy`) & PR #26 (`feat/phase2-decoy`) merged.**
- **Byte-identical assets synced into `edge/templates/`:**
  - `decoy/app/templates/login.html` → `edge/templates/login.html`
  - `decoy/app/templates/404.html` → `edge/templates/404.html`
  - `decoy/image/.env.template` → `edge/templates/env.tmpl`
  - `decoy/image/robots.txt` → `edge/templates/robots.txt`
  - `decoy/app/static/style.css` → `edge/templates/static/style.css`
  - `decoy/app/static/logo.svg` → `edge/templates/static/logo.svg`
- **`edge/web_proxy.py` default `static_dir` updated** to serve the bundled
  `edge/templates/static/` directory pre-auth with zero allocations. Byte parity
  is enforced by `test_edge_templates_match_decoy_bytes` in
  `edge/tests/test_web_proxy.py`.
- **`POST /login` portal alignment confirmed:** in `decoy/app/app.py`, Flask
  verifies passwords against the SQLite `users` table (`admin`/`admin123` works
  on Flask; `deploy` remains SSH-only per `company.json`'s `"no portal users row"`).
- **Pre-auth protected prefixes aligned:** `/`, `/customers*`, `/orders*`,
  `/invoices*`, `/admin*`, and `/logout` redirect `302 -> /login`; unmatched
  paths return `404`.

*(Note for Phase 2 `plant_honeytoken`: generated credentials issued via
`POST /credentials/issue` use username `deploy` and a 14-character
`[A-Za-z0-9]` password; see `registry/API.md`.)*

### Remaining (Phase 3/4 Joint Verification)

- Live Web proxy → real Flask decoy container end-to-end check.

---

## 3. Security B (`@Toxkay`) — Controller Integration

### Resolved (Phase 0–2 Complete on `main`)

- **Phase 1 `Q9` & `Q10`:** `PROXY_PUBLIC_KEY` SSH re-origination and
  `DELETE /containers/{id}` → `POST /identities/{id}/expire` verified live on
  `decoy-host` (`BACKEND=incus`).
- **Phase 2 `Q1` (`9158436`):** Controller `POST /allocate` now supports
  optional `credentials: list[Credential]` for `deploy`, `admin`, and `backup`.
  `edge/gate.py` (`HttpControllerAllocator` + `Gate.evaluate`) now forwards the
  authenticated/generated credential on `POST /allocate` (covered by unit tests
  in `edge/tests/test_gate.py`).
- **Debian 12 `golden-base` `backup` user bug (`95b4fec`):** fixed in
  `deploy/REBUILD.md` (`/home/backup` + `/bin/bash`, without `-m` on
  `usermod`).

### Remaining (Phase 3/4 Joint Verification)

- Live re-test of `Q1` per-session password injection and `backup` SSH login on
  the rebuilt `golden-base` image.

---

## 4. AI (`@xelafares`) — Brain Health Endpoint (Phase 3)

### Resolved (`55d4b4f`, PR #27 on `main`)

- The `brain` service is in `docker-compose.yml` and exposes `GET /health` on
  port `8100` (`BRAIN_HEALTH_URL=http://brain:8100/health`).

### Remaining (Phase 3/4 Joint Verification)

- Live `brain_error` teardown check with `edge/brain_guard.py` polling the
  running `brain` container (`BRAIN_HEALTH_URL=http://brain:8100/health`).
