Owner: B (Karen). Called by: A (gate, proxies), C (injector), D (events, debugging).
Status: v0.2 + A's answers from `edge/skeleton` (`edge/CONTRACTS.md`, `edge/gate.yaml`, `registry/API.md`).
Items marked **OPEN** still need a person's answer. Items marked **CODE** need a change in `controller/app/`.

## 1. Purpose and rules

The Backend is the **only** way anything in the system touches a decoy container. The controller (FastAPI) exposes it over HTTP. The Edge and the Brain's injector call the controller. Neither ever talks to Incus or Docker directly.

1. **One container per attacker identity, never shared.**
2. **Commands over HTTP, events over the bus.** Events are written to the Redis stream `events` (see section 6). They travel one way only.
3. **The decoy never talks to the LLM or the Brain.** The only path from the Brain into a container is `inject` through the controller.
4. **Nothing runs inside the decoy** except what the golden image already contains (`sshd`, the portal app). All operations are performed from the host.
5. **The runtime is swappable.** `BACKEND=docker` (development stand-in) and `BACKEND=incus` (integration, demos; Phase 1, answers 501 now) implement the same interface. The same contract tests run against both.
6. **Fail safe.** If something goes wrong, the Backend refuses or destroys. It never leaves a half-working container reachable.

The Docker stand-in is **not** a real decoy (no init, no `sshd`, no real isolation, no disk limit). Never use it for cage tests.

## 2. Operations overview

| Operation | HTTP | Called by | Purpose |
| --- | --- | --- | --- |
| `allocate` | `POST /allocate` | A | Give an identity a container |
| `inject` | `POST /containers/{container_id}/inject` | C (injector) | Add one file to a running container |
| `report` | `GET /containers/{container_id}/report` | D, debugging | State and resource counters |
| `destroy` | `DELETE /containers/{container_id}` | A, controller timers | Save evidence, then delete |
| `list` | `GET /containers` | A (restart recovery), debugging | List live containers *(new in 0.2, already in the code)* |
| `health` | `GET /health` | everyone | Controller is up *(new in 0.2, already in the code)* |

All bodies are JSON. Errors use the format in section 5.

## 3. Operations in detail

### 3.1 `allocate`

Request:

| Field | Type | Notes |
| --- | --- | --- |
| `identity_id` | string, 1 to 200 chars | Opaque. Issued by A's registry (looks like `id-4a91f20c3b8e1104`). Stored, never parsed. |
| `credentials` | list of `{username, password}`, optional | **Phase 2 only** (A, Q1). The per-visitor password(s) set inside the container so `sudo` and `su` behave normally. Phase 1: not sent. |

Response (200):

| Field | Type | Notes |
| --- | --- | --- |
| `container_id` | string | `decoy-` + 8 lowercase hex. Equal to the instance name. |
| `ip` | string | Address on the decoy bridge. Only the proxies can reach it. |
| `ssh_port` | integer | 22 |
| `reused` | boolean | `true` if this identity already had a live container |

Behavior:

- **Idempotent per identity.** A live container for the identity is returned with `reused: true`. Never a second one.
- Takes a pre-started container from the warm pool and refills the pool in the background (Phase 1; the Docker stand-in creates on demand).
- The identity-to-container mapping is stored on the container itself (Incus `user.identity_id`, Docker label) so it survives a controller restart. **OPEN (Phase 1):** verify `user.*` keys on our Incus version.
- Installs the **proxy's public key** into `~<user>/.ssh/authorized_keys` for **every allowed SSH bait user** (`deploy`, `admin`, `backup`). The proxy holds the private key. **Q2 answered by A.** How B receives the public key is a small **OPEN** point (Q9).
- **Must answer within 15 seconds.** A's gate calls `POST /allocate` with a 15 s timeout. Any error or timeout keeps the gate closed.
- **"Reachable" means two checks pass:** SSH accepts a connection **and** the portal answers `GET /healthz` with `ok` (C's routes file reserves `/healthz` "for the controller"). Only then does `allocate` return. *(Phase 1; the stand-in has neither service.)*
- **Portal sync-status file:** C's design shows a "last sync" time from a static file and asks that the controller refresh it at allocation so it looks fresh. See **OPEN Q8**.
- Errors: `pool_empty`, `allocate_failed`.

### 3.2 `inject`

Adds **one file** to a running container. Injection only adds. It never modifies or removes anything.

Request:

| Field | Type | Notes |
| --- | --- | --- |
| `path` | string | See path rules below |
| `content_b64` | string | Valid base64. **Max 5 MiB decoded.** |
| `mode` | string | Octal, 3 or 4 digits, default `"0644"`. **setuid / setgid / sticky are refused.** |
| `owner` | string | Name (`[a-z_][a-z0-9_-]{0,31}`) or numeric uid, default `root` |
| `group` | string | Same, default `root` |
| `mtime` | ISO 8601 or null | Best effort. A time without a timezone is read as UTC. |

Response (200):

| Field | Type | Notes |
| --- | --- | --- |
| `ok` | boolean |  |
| `path` | string | The path written |
| `mtime_set` | boolean or null | `null`: none requested. `false`: requested but not applied. |

Behavior (updated with the Phase 0 spike):

- **The caller always sends `owner`, `group` and `mode` explicitly.** The backend does not guess; defaults exist only so a malformed call is still safe.
- Implemented host-side (Incus `file push`; Docker equivalent). Nothing is installed in the container.
- **Refuses to overwrite** an existing path (`path_exists`). The spike showed Incus does *not* refuse by itself, so the backend checks first. C's freeze rule against the seen-ledger is the main check; this is the second, independent one.
- **Missing parent folders are created with the file's uid/gid and mode `0750`.** *(This replaces v0.1's "owned like the nearest existing parent", which the spike did not confirm.)*
- **mtime can be set. ctime and birth time cannot be backdated** (they show the injection time). This is a documented limit, not a bug.
- **Path rules** (code: `paths.py`). The path must be absolute, contain no `..` and no null byte, be already normalized (no `//`, `.`, trailing `/`), and sit **inside** one of the roots in section 7 of `container-layout.md`: `/home`, `/opt`, `/var/www`, `/srv`, `/tmp`. The root itself is not a valid target. Paths that reach those roots **through a symlink are refused**, because the decoy filesystem is attacker-controlled.
- Known race: a file created inside the decoy between the existence check and the write is not detected.
- Errors: `not_found`, `path_invalid`, `path_exists`, `inject_failed`.

### 3.3 `report`

Response (200): `container_id`, `identity_id`, `state`, `created_at` (ISO 8601), `uptime_s`, `resources` (`cpu_pct`, `mem_bytes`, `disk_bytes`, `processes`).

- `state` is `starting`, `running` or `destroying`. The Docker stand-in can also return `stopped` for a container that exited. **CODE/OPEN:** either add `stopped` to the contract (proposal: yes) or map it to `destroying`.
- A snapshot for debugging and for D. Periodic resource events are **not** in D's event list yet (see section 6).
- Errors: `not_found`.

### 3.4 `destroy`

Response (200): `destroyed` (true also when it was already gone), `diff_saved` (false if saving the filesystem diff failed).

Order of work:

1. Mark the container `destroying`. New `inject` calls get `not_found`.
2. Save the filesystem diff to `EVIDENCE_DIR`.
3. Delete the container. **Delete even if the diff failed**; report `diff_saved: false`.
4. Emit `container_destroyed`.

Idempotent: destroying a container that is already gone returns ok. Errors: `destroy_failed`.

### 3.5 `list` (new)

`GET /containers` returns `{ "containers": [ { container_id, identity_id, ip, state, created_at } ] }`. Used by A to rebuild its view after a restart. Error: `list_failed` (502, retryable).

## 4. Identifiers

| ID | Owner | Format | Notes |
| --- | --- | --- | --- |
| `identity_id` | A (registry) | opaque string | Stored, never parsed |
| `container_id` | B | `decoy-[0-9a-f]{8}` | Same as the instance name |
| `session_id` | Edge (A) | opaque | Never created by the Backend; Backend events carry `null` |

## 5. Errors

All errors: `{ "error": { "code": "...", "message": "...", "retryable": true|false } }`

| Code | HTTP | When | Retryable |
| --- | --- | --- | --- |
| `pool_empty` | 503 | No warm container and creating one failed or timed out | yes |
| `allocate_failed` | 502 | Created but did not become reachable | yes |
| `not_found` | 404 | Unknown `container_id`, or being destroyed | no |
| `path_invalid` | 422 | Not absolute, `..`, not normalized, outside roots, or via a symlink | no |
| `path_exists` | 409 | Target already exists | no |
| `inject_failed` | 502 | The push or a follow-up step failed | yes |
| `destroy_failed` | 500 | Delete failed after retries | yes |
| `list_failed` | 502 | The runtime could not list containers *(new)* | yes |

Fail-safe rule for callers: if `allocate` fails, the gate must **not** open.

`backend_unavailable` (503, retryable, **added in 0.2 and now in the code**) means the runtime itself is not reachable, for example no Docker daemon. A's gate treats **any** non-2xx answer from `/allocate` as `allocate_failed` and stays closed, so no gate change is needed.

## 6. Events

D's contract (`common/EVENTS.md`, v1.0) is the authority. The Backend publishes to the Redis stream **`events`**; each message has one field `data` holding the event as JSON.

Envelope, as D defines it: `event_id`, `ts` (UTC, timezone required), `session_id`, `identity_id`, `door`, `type`, `payload`, `schema_version`. Unknown fields are rejected.

Answers from D's contract:

| Field | Backend value | Answers |
| --- | --- | --- |
| `door` | `"internal"` (required; `null` is rejected) | **Q5** |
| `session_id` | `null` | **Q5** |
| `schema_version` | `"1.0"` (a string) |  |
| `type` | one of D's allowed types only |  |

D's allowed `type` list contains exactly two Backend events:

| `type` | When | Payload |
| --- | --- | --- |
| `container_allocated` | After `allocate` succeeds | `container_id`, `reused` |
| `container_destroyed` | After delete | `container_id`, `diff_saved` |

**CODE (needs fixing, the current `events.py` would be rejected by D's validator):**

- `door` is written as `null`: must be `"internal"`.
- `schema_version` is written as the number `1`: must be the string `"1.0"`.
- Types are written with dots (`container.allocated`): must be `container_allocated` / `container_destroyed`.
- Events go to stdout only: add the Redis `events` stream and validate with `common.events.Event` before sending.

**OPEN, ask D:** v0.1 also wanted `container.injected`, `container.resources`, `container.diff_saved` and `container.error`. They are not in D's list. Option 1: D adds types (a reviewed PR that bumps `schema_version`). Option 2: those stay as log lines only. **Proposal:** option 2 for now, except ask D to add `container_error` and `container_injected` if the dashboard needs them.

**Q7 answered:** the seen-ledger is built from proxy events, so the Backend emits nothing for it.

## 7. Lifecycle and limits

- One container per identity.
- Profile caps: 2 CPU, 1 GiB RAM, 512 processes, 5 GiB disk. The Docker stand-in applies CPU, memory and PIDs only.
- Idle (15 min) and hard cap (2 h) are enforced by A's proxies, which call `destroy`. Fixed bait logins (`bait_fixed`) get a shorter cap of 30 min in the proxy. **Q6 answered: yes**, the controller also enforces the 2 h cap as a backstop, and it does not need to know the login kind.
- Maximum number of containers: **2** (`limits.max_containers` in A's `gate.yaml`). The controller enforces the same number as a second check. **CODE (Phase 1):** read it from an env var, `MAX_CONTAINERS`, default 2.
- Base image: **Debian 12** (matches C's Universe: `alex-app01` runs Debian 12). Default `DECOY_IMAGE` in the code is still `ubuntu:24.04` **CODE:** change to `debian:12`.

## 8. Questions and status

| # | Question | Ask | Status |
| --- | --- | --- | --- |
| Q1 | What does A need in `allocate` beyond `identity_id`? | A | **ANSWERED.** Phase 1: `identity_id` only. Phase 2: optional `credentials` list `[{username, password}]`. |
| Q2 | How does the proxy authenticate its second SSH hop? | A | **ANSWERED.** Controller installs the proxy's public key for `deploy`, `admin`, `backup`. |
| Q3 | Allowed inject roots and owners | C | **ANSWERED in code and layout:** `/home`, `/opt`, `/var/www`, `/srv`, `/tmp`; caller sets owner. C to tick approval. |
| Q4 | Can `mtime` be set? What does `ctime` show? | B | **ANSWERED by the spike:** mtime yes, ctime and birth time no. |
| Q5 | `session_id` and `door` in Backend events | D | **ANSWERED:** `null` and `"internal"`. |
| Q6 | Controller enforces 2 h backstop | A, B | **ANSWERED: yes.** |
| Q7 | Seen-ledger needs a Backend event? | D | **ANSWERED:** no. |
| Q8 | Who refreshes the portal's sync-status file at allocation, and with what? | C, B | **OPEN.** Proposal: the controller writes it at allocation (one more `inject`-style host write). C names the path and format. |
| Q9 | How does B get the proxy's **public** key? | A, B | **OPEN.** Proposal: the env var `PROXY_PUBLIC_KEY` (one OpenSSH line) in the controller's config. |
| Q10 | The registry has `POST /identities/{id}/expire`, "called when a decoy container is destroyed". Who calls it? | A | **OPEN.** Proposal: A's proxy calls it right after `DELETE /containers/{id}`. The controller does not depend on the registry. |

## Change log

| Version | Date | Change |
| --- | --- | --- |
| 0.1 | 2026-11-30 | First draft |
| 0.3 | 2026-12-06 | A's answers (Q1, Q2, Q6, container cap 2, 15 s timeout, gate fails closed on any error); Q9 and Q10 added |
| 0.2 | 2026-12-06 | Added `list` and `health`; `mtime_set`; spike results (overwrite check, parent folders, mtime/ctime); stricter path and mode rules; `list_failed`; events aligned to D's envelope (Q5, Q7); `/healthz` in "reachable"; Debian 12; Q8 added |

Owner: B (Karen). Called by: A (gate, proxies), C (injector), D (events, debugging).
Status: v0.1 + answers found in the repo + spike results + what the controller code actually does.
Items marked **OPEN** still need a person's answer. Items marked **CODE** need a change in `controller/app/`.

## 1. Purpose and rules

The Backend is the **only** way anything in the system touches a decoy container. The controller (FastAPI) exposes it over HTTP. The Edge and the Brain's injector call the controller. Neither ever talks to Incus or Docker directly.

1. **One container per attacker identity, never shared.**
2. **Commands over HTTP, events over the bus.** Events are written to the Redis stream `events` (see section 6). They travel one way only.
3. **The decoy never talks to the LLM or the Brain.** The only path from the Brain into a container is `inject` through the controller.
4. **Nothing runs inside the decoy** except what the golden image already contains (`sshd`, the portal app). All operations are performed from the host.
5. **The runtime is swappable.** `BACKEND=docker` (development stand-in) and `BACKEND=incus` (integration, demos; Phase 1, answers 501 now) implement the same interface. The same contract tests run against both.
6. **Fail safe.** If something goes wrong, the Backend refuses or destroys. It never leaves a half-working container reachable.

The Docker stand-in is **not** a real decoy (no init, no `sshd`, no real isolation, no disk limit). Never use it for cage tests.

## 2. Operations overview

| Operation | HTTP | Called by | Purpose |
| --- | --- | --- | --- |
| `allocate` | `POST /allocate` | A | Give an identity a container |
| `inject` | `POST /containers/{container_id}/inject` | C (injector) | Add one file to a running container |
| `report` | `GET /containers/{container_id}/report` | D, debugging | State and resource counters |
| `destroy` | `DELETE /containers/{container_id}` | A, controller timers | Save evidence, then delete |
| `list` | `GET /containers` | A (restart recovery), debugging | List live containers *(new in 0.2, already in the code)* |
| `health` | `GET /health` | everyone | Controller is up *(new in 0.2, already in the code)* |

All bodies are JSON. Errors use the format in section 5.

## 3. Operations in detail

### 3.1 `allocate`

Request:

| Field | Type | Notes |
| --- | --- | --- |
| `identity_id` | string, 1 to 200 chars | Opaque. Issued by A's registry. Stored, never parsed. |

Response (200):

| Field | Type | Notes |
| --- | --- | --- |
| `container_id` | string | `decoy-` + 8 lowercase hex. Equal to the instance name. |
| `ip` | string | Address on the decoy bridge. Only the proxies can reach it. |
| `ssh_port` | integer | 22 |
| `reused` | boolean | `true` if this identity already had a live container |

Behavior:

- **Idempotent per identity.** A live container for the identity is returned with `reused: true`. Never a second one.
- Takes a pre-started container from the warm pool and refills the pool in the background (Phase 1; the Docker stand-in creates on demand).
- The identity-to-container mapping is stored on the container itself (Incus `user.identity_id`, Docker label) so it survives a controller restart. **OPEN (Phase 1):** verify `user.*` keys on our Incus version.
- Installs the **proxy's public key** into `authorized_keys`. **OPEN Q2** (A to confirm).
- **"Reachable" means two checks pass:** SSH accepts a connection **and** the portal answers `GET /healthz` with `ok` (C's routes file reserves `/healthz` "for the controller"). Only then does `allocate` return. *(Phase 1; the stand-in has neither service.)*
- **Portal sync-status file:** C's design shows a "last sync" time from a static file and asks that the controller refresh it at allocation so it looks fresh. See **OPEN Q8**.
- Errors: `pool_empty`, `allocate_failed`.

### 3.2 `inject`

Adds **one file** to a running container. Injection only adds. It never modifies or removes anything.

Request:

| Field | Type | Notes |
| --- | --- | --- |
| `path` | string | See path rules below |
| `content_b64` | string | Valid base64. **Max 5 MiB decoded.** |
| `mode` | string | Octal, 3 or 4 digits, default `"0644"`. **setuid / setgid / sticky are refused.** |
| `owner` | string | Name (`[a-z_][a-z0-9_-]{0,31}`) or numeric uid, default `root` |
| `group` | string | Same, default `root` |
| `mtime` | ISO 8601 or null | Best effort. A time without a timezone is read as UTC. |

Response (200):

| Field | Type | Notes |
| --- | --- | --- |
| `ok` | boolean |  |
| `path` | string | The path written |
| `mtime_set` | boolean or null | `null`: none requested. `false`: requested but not applied. |

Behavior (updated with the Phase 0 spike):

- **The caller always sends `owner`, `group` and `mode` explicitly.** The backend does not guess; defaults exist only so a malformed call is still safe.
- Implemented host-side (Incus `file push`; Docker equivalent). Nothing is installed in the container.
- **Refuses to overwrite** an existing path (`path_exists`). The spike showed Incus does *not* refuse by itself, so the backend checks first. C's freeze rule against the seen-ledger is the main check; this is the second, independent one.
- **Missing parent folders are created with the file's uid/gid and mode `0750`.** *(This replaces v0.1's "owned like the nearest existing parent", which the spike did not confirm.)*
- **mtime can be set. ctime and birth time cannot be backdated** (they show the injection time). This is a documented limit, not a bug.
- **Path rules** (code: `paths.py`). The path must be absolute, contain no `..` and no null byte, be already normalized (no `//`, `.`, trailing `/`), and sit **inside** one of the roots in section 7 of `container-layout.md`: `/home`, `/opt`, `/var/www`, `/srv`, `/tmp`. The root itself is not a valid target. Paths that reach those roots **through a symlink are refused**, because the decoy filesystem is attacker-controlled.
- Known race: a file created inside the decoy between the existence check and the write is not detected.
- Errors: `not_found`, `path_invalid`, `path_exists`, `inject_failed`.

### 3.3 `report`

Response (200): `container_id`, `identity_id`, `state`, `created_at` (ISO 8601), `uptime_s`, `resources` (`cpu_pct`, `mem_bytes`, `disk_bytes`, `processes`).

- `state` is `starting`, `running` or `destroying`. The Docker stand-in can also return `stopped` for a container that exited. **CODE/OPEN:** either add `stopped` to the contract (proposal: yes) or map it to `destroying`.
- A snapshot for debugging and for D. Periodic resource events are **not** in D's event list yet (see section 6).
- Errors: `not_found`.

### 3.4 `destroy`

Response (200): `destroyed` (true also when it was already gone), `diff_saved` (false if saving the filesystem diff failed).

Order of work:

1. Mark the container `destroying`. New `inject` calls get `not_found`.
2. Save the filesystem diff to `EVIDENCE_DIR`.
3. Delete the container. **Delete even if the diff failed**; report `diff_saved: false`.
4. Emit `container_destroyed`.

Idempotent: destroying a container that is already gone returns ok. Errors: `destroy_failed`.

### 3.5 `list` (new)

`GET /containers` returns `{ "containers": [ { container_id, identity_id, ip, state, created_at } ] }`. Used by A to rebuild its view after a restart. Error: `list_failed` (502, retryable).

## 4. Identifiers

| ID | Owner | Format | Notes |
| --- | --- | --- | --- |
| `identity_id` | A (registry) | opaque string | Stored, never parsed |
| `container_id` | B | `decoy-[0-9a-f]{8}` | Same as the instance name |
| `session_id` | Edge (A) | opaque | Never created by the Backend; Backend events carry `null` |

## 5. Errors

All errors: `{ "error": { "code": "...", "message": "...", "retryable": true|false } }`

| Code | HTTP | When | Retryable |
| --- | --- | --- | --- |
| `pool_empty` | 503 | No warm container and creating one failed or timed out | yes |
| `allocate_failed` | 502 | Created but did not become reachable | yes |
| `not_found` | 404 | Unknown `container_id`, or being destroyed | no |
| `path_invalid` | 422 | Not absolute, `..`, not normalized, outside roots, or via a symlink | no |
| `path_exists` | 409 | Target already exists | no |
| `inject_failed` | 502 | The push or a follow-up step failed | yes |
| `destroy_failed` | 500 | Delete failed after retries | yes |
| `list_failed` | 502 | The runtime could not list containers *(new)* | yes |

Fail-safe rule for callers: if `allocate` fails, the gate must **not** open.

**OPEN (proposal):** add `backend_unavailable` (503, retryable) for "the runtime itself is not reachable" (for example no Docker daemon). Today that case is an unhandled 500 with a stack trace. A decides whether the gate treats it like `allocate_failed`.

## 6. Events

D's contract (`common/EVENTS.md`, v1.0) is the authority. The Backend publishes to the Redis stream **`events`**; each message has one field `data` holding the event as JSON.

Envelope, as D defines it: `event_id`, `ts` (UTC, timezone required), `session_id`, `identity_id`, `door`, `type`, `payload`, `schema_version`. Unknown fields are rejected.

Answers from D's contract:

| Field | Backend value | Answers |
| --- | --- | --- |
| `door` | `"internal"` (required; `null` is rejected) | **Q5** |
| `session_id` | `null` | **Q5** |
| `schema_version` | `"1.0"` (a string) |  |
| `type` | one of D's allowed types only |  |

D's allowed `type` list contains exactly two Backend events:

| `type` | When | Payload |
| --- | --- | --- |
| `container_allocated` | After `allocate` succeeds | `container_id`, `reused` |
| `container_destroyed` | After delete | `container_id`, `diff_saved` |

**CODE (needs fixing, the current `events.py` would be rejected by D's validator):**

- `door` is written as `null`: must be `"internal"`.
- `schema_version` is written as the number `1`: must be the string `"1.0"`.
- Types are written with dots (`container.allocated`): must be `container_allocated` / `container_destroyed`.
- Events go to stdout only: add the Redis `events` stream and validate with `common.events.Event` before sending.

**OPEN, ask D:** v0.1 also wanted `container.injected`, `container.resources`, `container.diff_saved` and `container.error`. They are not in D's list. 

Option 1: D adds types (a reviewed PR that bumps `schema_version`). 

Option 2: those stay as log lines only. **Proposal:** option 2 for now, except ask D to add `container_error` and `container_injected` if the dashboard needs them.

**Q7 answered:** the seen-ledger is built from proxy events, so the Backend emits nothing for it.

## 7. Lifecycle and limits

- One container per identity.
- Profile caps: 2 CPU, 1 GiB RAM, 512 processes, 5 GiB disk. The Docker stand-in applies CPU, memory and PIDs only.
- Idle (about 15 min) and hard cap (2 h) are enforced by A's proxies, which call `destroy`. **Q6 (OPEN):** the controller also enforces the 2 h cap as a backstop. Proposal: yes.
- Maximum number of containers: set with A in `gate.yaml`. **OPEN.**
- Base image: **Debian 12** (matches C's Universe: `alex-app01` runs Debian 12). Default `DECOY_IMAGE` in the code is still `ubuntu:24.04` **CODE:** change to `debian:12`.

## 8. Questions and status

| # | Question | Ask | Status |
| --- | --- | --- | --- |
| Q1 | What does A need in `allocate` beyond `identity_id`? C's Universe says `deploy` is "the per-visitor credential issued at /.env" and `credential_issued` is a D event, so the registry creates a per-visitor password. | A | **OPEN.** Proposal: optional `login_user` (default `deploy`) and `password`, set inside the container at allocation. |
| Q2 | How does the proxy authenticate its second SSH hop? | A | **OPEN.** Proposal: controller installs the proxy's public key. |
| Q3 | Allowed inject roots and owners | C | **ANSWERED in code and layout:** `/home`, `/opt`, `/var/www`, `/srv`, `/tmp`; caller sets owner. C to tick approval. |
| Q4 | Can `mtime` be set? What does `ctime` show? | B | **ANSWERED by the spike:** mtime yes, ctime and birth time no. |
| Q5 | `session_id` and `door` in Backend events | D | **ANSWERED:** `null` and `"internal"`. |
| Q6 | Controller enforces 2 h backstop | A, B | **OPEN**, proposal yes. |
| Q7 | Seen-ledger needs a Backend event? | D | **ANSWERED:** no. |
| Q8 | Who refreshes the portal's sync-status file at allocation, and with what? | C, B | **OPEN.** Proposal: the controller writes it at allocation (one more `inject`-style host write). C names the path and format. |

## Change log

| Version | Date | Change |
| --- | --- | --- |
| 0.1 | 2026-11-30 | First draft |
| 0.2 | 2026-12-06 | Added `list` and `health`; `mtime_set`; spike results (overwrite check, parent folders, mtime/ctime); stricter path and mode rules; `list_failed`; events aligned to D's envelope (Q5, Q7); `/healthz` in "reachable"; Debian 12; Q8 added |