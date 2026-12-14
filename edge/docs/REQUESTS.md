# Edge Open Requests & Handoff Status (v0.3, owner: Sonosy)

Integration status and open requests from Security A (`edge/`, `registry/`) to
Security D (`common/`, `observability/`), Security C (`decoy/`), Security B
(`controller/`), and AI (`brain/`).

---

## 1. Security D (`@karim-abdelaziz412`) — Events & Seen-Ledger

Reference: `common/events.py`, `common/EVENTS.md`, and `observability/`.

### Resolved (`9df5855`, `92edded`, `ae60315` on `main`)

- **Five Edge `EventType`s added and wired:** `session_started`,
  `session_ended`, `gate_decision`, `capacity_denied`, `ip_blocked`.
- **`common/EVENTS.md` (`ae60315`) updated with both answers:**
  1. `ssh_auth_attempt` logs every SSH-door login attempt (`door: "ssh"`), while
     `gate_decision` records the unified Gate verdict across both `ssh` and `web`
     after rate-limit, root check, Registry authentication, and capacity checks.
  2. `cwd` on `ssh_command` is confirmed **optional** because the SSH proxy
     relays raw PTY bytes outside the container and cannot reliably track `cd`,
     subshells, or symlinks.
- **`observability/` compatibility verified (`92edded` on `main`):**
  - `observability/ingest.py` reads Redis Stream `events` field `"data"` and
    validates via `common.events.Event`, matching `edge/events.py` (`EVENTS_STREAM = "events"`).
  - `observability/seen.py` extracts `SeenItem` rows using `method`, `path`,
    `query`, `status_code`, and `redirect_location` on `web_request`, and
    `command` (plus optional `cwd`) on `ssh_command` — all emitted by Edge.
  - **`src_ip` `(proposal)` keys confirmed:** Edge already emits `src_ip` on both
    `ssh_auth_attempt` and `web_request`.
  - **Note on `observability/README.md`'s Phase 1 limit (`identity_id` required
    for seen-ledger):** Edge attaches `identity_id` on every `ssh_command`,
    `GET /.env`, accepted `POST /login`, and authenticated `web_request`.
    Pre-auth probes and redirects intentionally keep `identity_id: null` so
    unauthenticated scans do not allocate identities or containers.

### Open / Pending Confirmation from D

- **Confirm Phase 2 additive Tier 0 optional `payload` keys in `common/EVENTS.md`:**

| Event `type` | Additional optional `payload` keys emitted by Edge |
| --- | --- |
| `ssh_auth_attempt` | `hassh`, `client_version`, `offered_pubkey_fingerprints`, `likely_bot`, `is_returner` |
| `ssh_command` | `mode` (`"exec"` \| `"shell"`), `interval_ms` |
| `web_request` | `tls_fingerprint` (when `X-TLS-JA3`/`X-JA3-Fingerprint`/`X-JA4` header or TLS `ssl_object` is present) |
| `session_started` | `hassh` (SSH) or `tls_fingerprint` (Web), `is_returner`, `likely_bot` |
| `session_ended` | `likely_bot` (SSH) |

- **Phase 3 joint verification:** run a live Redis → `observability/ingest.py`
  (`sessions.db`) check alongside Edge's front-door red-team suite
  (`edge/tests/test_redteam.py`).

---

## 2. Security C (`@El-basel`) — Byte-Identical Templates & Decoy Auth

Reference: `decoy/app/routes.md`, `decoy/universe/company.json` (`07a275b`), and
C's branch `feat/phase1-decoy` (`6fdd8b3`).

*(Resolved: `decoy/universe/company.json` `07a275b` now aligns `deploy`, `admin`,
and `backup` with `edge/gate.yaml` and B's `golden-base`.)*

### Delivered on `feat/phase1-decoy` (`6fdd8b3`, awaiting merge to `main`)

- `decoy/app/templates/login.html` — static HTML (`username`/`password` inputs,
  no CSRF/nonce/timestamp), referencing `/static/style.css` and `/static/logo.svg`.
- `decoy/app/templates/404.html` — static HTML referencing `/static/style.css`
  and `/static/logo.svg`.
- `decoy/image/.env.template` — matches `alex-app01` with `{username}` and
  `{password}` placeholders for Registry substitution.
- `decoy/image/robots.txt` — exact `Disallow` rules (`/admin`, `/customers`,
  `/orders`, `/invoices`), matching `edge/templates/robots.txt`.
- `decoy/app/static/style.css` and `decoy/app/static/logo.svg` —
  `edge/web_proxy.py` already supports pre-auth `/static/*` via `WEB_STATIC_DIR`.

Once `feat/phase1-decoy` merges to `main`, A will replace the placeholder files in
`edge/templates/` with C's files and wire the static assets so pre-auth and
post-auth pages are byte-identical.

### Still Open from C

1. **Merge `feat/phase1-decoy` to `main`** (and notify A when `decoy/app/`
   Flask routes are ready).
2. **`POST /login` portal alignment:**
   - Confirm seeded `admin` / `admin123` works on Flask `POST /login` when Edge
     forwards the raw login POST after Gate passes.
   - Confirm whether generated `deploy` credentials from `/.env` stay SSH-only
     (per `company.json`'s `"no portal users row"`) or also authenticate on the
     Flask portal (and if so, agree on a trusted header or lookup mechanism
     since Flask's SQLite DB is read-only).
3. **Confirm pre-auth protected prefixes:** before container allocation,
   `edge/web_proxy.py` redirects `/` and `/customers*`, `/orders*`, `/invoices*`,
   `/admin*`, `/logout` (`302 -> /login`) and returns `404` for unmatched paths.

*(Note for Phase 2 `plant_honeytoken`: generated credentials issued via
`POST /credentials/issue` use username `deploy` and a 14-character
`[A-Za-z0-9]` password; see `registry/API.md`.)*

---

## 3. Security B (`@Toxkay`) — Controller Integration

- **Resolved (Phase 1 `Q9` & `Q10`):** `PROXY_PUBLIC_KEY` SSH re-origination
  and `DELETE /containers/{id}` → `POST /identities/{id}/expire` verified live
  on `decoy-host` (`BACKEND=incus`).

### Open Items Needed from B

1. **Debian 12 `golden-base` `backup` user bug:** Debian 12 ships a built-in
   system user `backup` (`backup:x:34:34:backup:/var/backups:/usr/sbin/nologin`),
   so `useradd -m -s /bin/bash backup` in `deploy/REBUILD.md` leaves `backup`
   with home `/var/backups` and shell `/usr/sbin/nologin`, while
   `incus_backend.py::_install_proxy_key` writes
   `/home/backup/.ssh/authorized_keys` — causing second-hop SSH pubkey auth for
   `backup` to fail (while `admin` and `deploy` succeed). Fix via
   `usermod -d /home/backup -m -s /bin/bash backup` in `deploy/REBUILD.md`.
2. **Phase 2 (`Q1`):** notify A once `POST /allocate` adds support for the
   optional `credentials` list (`[{"username": "...", "password": "..."}]`) so
   `HttpControllerAllocator` can pass per-session passwords at allocation.

---

## 4. AI (`@xelafares`) — Brain Health Endpoint (Phase 3)

- `edge/brain_guard.py` (`BrainHealthMonitor`, configured via
  `BRAIN_HEALTH_URL`) polls the Brain HTTP health endpoint and tears down active
  sessions cleanly (`session_ended(reason="brain_error")`) after consecutive
  failures.
- **Open Item Needed from AI:** confirm the Brain HTTP health endpoint URL/path
  (e.g. `GET /health` returning `200 OK`) once the Brain service is added to
  `docker-compose.yml` (until then `BRAIN_HEALTH_URL` remains unset and the
  guard stays inert).
