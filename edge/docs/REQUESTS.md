# Edge Open Requests & Handoff Status (v0.2, owner: Sonosy)

Integration status and open requests from Security A (`edge/`, `registry/`) to
Security D (`common/`, `observability/`), Security C (`decoy/`), and Security B
(`controller/`).

---

## 1. Security D (`@karim-abdelaziz412`) — Events & Seen-Ledger

Reference: `common/events.py` and `common/EVENTS.md`.

### Phase 0/1 Requests — Resolved (`9df5855` on `main`)

- **Five Edge `EventType`s added and wired:** `session_started`,
  `session_ended`, `gate_decision`, `capacity_denied`, `ip_blocked`.
- **Payload alignment completed:** `web_post_body.body` is truncated to **4 KiB**
  in `edge/web_proxy.py` (while full bodies still forward upstream), `user_agent`
  is sent on `web_request`, and `identity_id` is set on every `ssh_command`,
  `GET /.env`, and authenticated `web_request` (pre-auth probes/redirects keep
  `identity_id: null`).
- **Answers to D's two questions:**
  1. `ssh_auth_attempt` logs every SSH-door password attempt (`door: "ssh"`),
     while `gate_decision` records the unified Gate verdict across both `ssh` and
     `web` after rate-limit, `denied_user`, Registry auth, and capacity checks.
  2. `cwd` on `ssh_command` remains **optional** because the SSH proxy relays raw
     PTY bytes outside the container and cannot reliably track `cd`, subshells,
     or symlinks.

### Phase 2 Additive Tier 0 Keys (for confirmation in `common/EVENTS.md`)

Edge now attaches optional Phase 2 telemetry inside `payload`:

| Event `type` | Additional optional `payload` keys emitted by Edge |
| --- | --- |
| `ssh_auth_attempt` | `hassh`, `client_version`, `offered_pubkey_fingerprints`, `likely_bot`, `is_returner` |
| `ssh_command` | `mode` (`"exec"` \| `"shell"`), `interval_ms` |
| `web_request` | `tls_fingerprint` (when `X-TLS-JA3`/`X-JA3-Fingerprint`/`X-JA4` header or TLS `ssl_object` is present) |
| `session_started` | `hassh` (SSH) or `tls_fingerprint` (Web), `is_returner`, `likely_bot` |
| `session_ended` | `likely_bot` (SSH) |

---

## 2. Security C (`@El-basel`) — Byte-Identical Templates & Decoy Auth

Reference: `decoy/app/routes.md` ("Edge-owned paths" and "Rendering rules") and
`decoy/universe/company.json` (`07a275b`).

*(Resolved: `decoy/universe/company.json` `07a275b` now aligns `deploy`, `admin`,
and `backup` with `edge/gate.yaml` and B's `golden-base`.)*

### Open Items Needed from C

1. **Byte-identical `/login` HTML (`login.html`):** static HTML conforming to
   `decoy/app/routes.md` (no CSRF token, no nonce, no `now()`, no build
   hash/year), with form inputs named `username` and `password`. Placeholder now
   lives in `edge/templates/login.html`.
2. **Byte-identical `404` HTML (`404.html`):** exact HTML returned for unmatched
   paths (placeholder now in `edge/templates/404.html`).
3. **`/.env` template (`env.tmpl`):** Edge-only bait response matching
   `company.json` (`alex-app01`) with `{username}` and `{password}` placeholders
   filled by A's Registry before serving (placeholder now in
   `edge/templates/env.tmpl`). Flask should not expose `/.env` or ship a `.env`
   file in the web root.
4. **Referenced `/static/<path>` assets & `/robots.txt`:** any CSS, logo, or
   favicon referenced by `/login` or `404`, plus final `Disallow` rules for
   `/robots.txt` (currently `/admin`, `/customers`, `/orders`, `/invoices`).
5. **`POST /login` portal alignment:**
   - Confirm seeded `admin` / `admin123` works on Flask `POST /login` when Edge
     forwards the raw login POST after Gate passes.
   - Confirm whether generated `deploy` credentials from `/.env` should remain
     SSH-only on the container (per `company.json`'s `"no portal users row"`) or
     also authenticate on the Flask portal (and if so, agree on a trusted header
     or lookup mechanism since Flask's SQLite DB is read-only).
6. **Confirm pre-auth protected prefixes:** before container allocation,
   `edge/web_proxy.py` redirects `/` and `/customers*`, `/orders*`, `/invoices*`,
   `/admin*`, `/logout` (`302 -> /login`) and returns `404` for unmatched paths.

*(Note for Phase 2 `plant_honeytoken`: generated credentials issued via
`POST /credentials/issue` use username `deploy` and a 14-character
`[A-Za-z0-9]` password; see `registry/API.md`.)*

---

## 3. Security B (`@Toxkay`) — Controller Integration

- **Phase 1 `Q9` & `Q10`:** implemented and tested (`PROXY_PUBLIC_KEY` SSH
  re-origination and `DELETE /containers/{id}` → `POST /identities/{id}/expire`).
- **Phase 2 (`Q1`):** notify A once `POST /allocate` adds support for the
  optional `credentials` list (`[{"username": "...", "password": "..."}]`) so
  `HttpControllerAllocator` can pass per-session passwords at allocation.
