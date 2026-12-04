# Edge Open Requests to D and C (v0.1, owner: Sonosy)

Blocking items Security A needs from Security D (`common/`, `observability/`)
and Security C (`decoy/`) to finish the Phase 0 contracts and Phase 1 walking
skeleton.

## 1. Requests to D (`@karim-abdelaziz412`) — Events & Seen-Ledger

Reference: `common/events.py` and `common/EVENTS.md`.

### Missing `EventType` values

`common/events.py` currently defines `ssh_auth_attempt`, `ssh_command`,
`web_request`, `web_post_body`, `credential_issued`, `container_allocated`,
`container_destroyed`, `llm_call`, and `honeytoken_used`. Please add (or confirm
exact enum names for):

| Proposed `type` | Door | When emitted | Proposed `payload` fields |
| --- | --- | --- | --- |
| `session_started` | `ssh`, `web` | When a proxied session begins after gate pass | `src_ip`, `username`, `credential_kind` (`bait_fixed` \| `generated`), `container_id` |
| `session_ended` | `ssh`, `web` | When a proxied session terminates | `reason` (`idle_timeout` \| `hard_cap` \| `client_disconnect` \| `proxy_error` \| `brain_error`), `duration_s` |
| `gate_decision` | `ssh`, `web` | Every gate evaluation (allow or deny) | `decision` (`allow` \| `deny`), `reason`, `username`, `credential_kind`, `src_ip` |
| `capacity_denied` | `ssh`, `web` | Auth succeeded, but container cap reached (`gate.yaml`) or controller returned `pool_empty` / `allocate_failed` | `src_ip`, `username`, `reason`, `error_code` |
| `ip_blocked` | `ssh`, `web` | Rate limit triggered (>20 failed logins/min -> 15 min block) | `src_ip`, `failures_in_window`, `block_duration_s` |

### Payload schemas & seen-ledger fields

- `common/EVENTS.md` references "section 4" for event types and payload shapes,
  which is not written yet. Please define the required/optional `payload` keys
  for `ssh_auth_attempt`, `ssh_command`, `web_request`, `web_post_body`, and
  `credential_issued` so Edge emits exact matching fields.
- Confirm which fields on `web_request` and `ssh_command` D's seen-ledger
  consumes (e.g., `method`, `path`, `query`, `status_code`, `redirect_location`,
  `command`, `cwd`).
- Note for D & B: `controller/contracts/backend.md` uses dotted event names
  (`container.allocated`, `container.destroyed`), while `common/events.py` uses
  underscored names (`container_allocated`, `container_destroyed`).

---

## 2. Requests to C (`@El-basel`) — Edge-Served Templates & Static Assets

Reference: `decoy/app/routes.md` ("Edge-owned paths" and "Rendering rules").

Because `/login` and the `404` page are served by the Edge web proxy **before**
container allocation and by C's Flask app **after** allocation, both must render
**byte-identical** responses to satisfy the freeze rule. Please provide:

1. **`/login` HTML template** — static/rendered HTML conforming to the rendering
   rules in `decoy/app/routes.md` (no CSRF token, no per-request nonce/id, no
   `now()` timestamp, no footer build hash/year).
2. **`404` HTML template** — exact HTML returned for unmatched paths.
3. **`/.env` template** — Edge-only bait response matching `decoy/universe/company.json`
   (`alex-app01`) with a clear placeholder for the per-visitor 14-character
   generated password for `deploy` (stored in A's registry before serving).
4. **Referenced `/static/<path>` assets** — any CSS, logo, or favicon files
   referenced by `/login` or `404` so Edge can serve identical static bytes
   pre-allocation.
5. **`/robots.txt` content** — Edge-owned per `decoy/app/routes.md`; confirm the
   exact `User-agent` / `Disallow` lines to expose.
