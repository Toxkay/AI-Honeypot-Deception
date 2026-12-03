## 1. Purpose and rules

The Backend is the **only** way anything in the system touches a decoy container. The controller (FastAPI) exposes it over HTTP, and the Edge and the Brain call the controller. Neither ever talks to Incus or Docker directly.

Rules:

1. **One container per attacker identity, never shared.**
2. **Commands over HTTP, events over the bus.** The Backend answers requests over HTTP and publishes lifecycle and resource events to Redis Streams. Events travel one way only.
3. **The Decoy never talks to the LLM or the Brain.** The only path from the Brain into a container is `inject` through the controller.
4. **Nothing runs inside the decoy.** All operations are performed from the host.
5. **The runtime is swappable.** `BACKEND=docker` (development) and `BACKEND=incus` (integration, demos) implement exactly the same interface and behave the same from the caller's point of view.
6. **Fail safe.** If something goes wrong, the Backend refuses or destroys. It never leaves a half-working container reachable.

## 2. Operations overview

| Operation | HTTP | Called by | Purpose |
| --- | --- | --- | --- |
| `allocate` | `POST /allocate` | A (gate / proxies) | Give an identity a container (take one from the warm pool) |
| `inject` | `POST /containers/{container_id}/inject` | C / Brain (injector) | Add a file to a running container |
| `report` | `GET /containers/{container_id}/report` | D, debugging | Current state and resource counters |
| `destroy` | `DELETE /containers/{container_id}` | A, controller timers | Save evidence, then delete the container |

All bodies are JSON. Errors use the format in section 5.

## 3. Operations in detail

```bash
docker@docker-VirtualBox:~/Downloads/controller$ curl -s localhost:8000/openapi.json | python3 -c "import sys,json; [print(m.upper(), p) for p,v in json.load(sys.stdin)['paths'].items() for m in v]"
GET /health
POST /allocate
POST /containers/{container_id}/inject
GET /containers/{container_id}/report
DELETE /containers/{container_id}
```

or open http://localhost:8000/docs#/default

### 3.1 `allocate`

Gives an attacker identity a decoy container.

Request:

| Field | Type | Notes |
| --- | --- | --- |
| `identity_id` | string | Opaque. Issued by A's registry. The Backend never parses it. |

Response (200):

| Field | Type | Notes |
| --- | --- | --- |
| `container_id` | string | Format `decoy-xxxxxxxx` (8 hex characters). Equal to the instance name. |
| `ip` | string | Internal address on the decoy bridge. Only the proxies can reach it. |
| `ssh_port` | integer | Default 22 |
| `reused` | boolean | `true` if this identity already had a live container |

Behavior:

- **Idempotent per identity.** If the identity already has a live container, return that container with `reused: true`. Never create a second one.
- Takes a pre-started container from the warm pool, then refills the pool in the background.
- The mapping identity to container is stored on the container itself (Incus `user.*` config key, for example `user.identity_id`) so it survives a controller restart. *(verify in the spike that this works on our Incus version)*
- Installs the proxy's **public** key into the container's `authorized_keys`. The proxy holds the private key. The attacker never sees either. (see open question Q1)
- Returns only after SSH inside the container is reachable.
- Errors: `pool_empty`, `allocate_failed`.

### 3.2 `inject`

Adds one file to a running container. Injection **only adds**. It never modifies or removes anything.

Request:

| Field | Type | Notes |
| --- | --- | --- |
| `path` | string | Absolute path inside the container |
| `content_b64` | string | File content, base64 |
| `mode` | string | Octal string, default `"0644"` |
| `owner` | string | User name or numeric uid, default `root` |
| `group` | string | Group name or numeric gid, default `root` |
| `mtime` | string or null | ISO 8601, best effort (see open question Q4) |

Response (200):

| Field | Type | Notes |
| --- | --- | --- |
| `ok` | boolean |  |
| `path` | string | The path written |

Behavior:

- Implemented host-side (Incus: file push; Docker: equivalent copy). Nothing is installed in the container.
- Creates missing parent directories, owned like the nearest existing parent. (verify behavior in the spike)
- **Refuses to overwrite** an existing file (`path_exists`). The freeze rule is enforced by C's injector against the seen-ledger. This is a second, independent safety check, so a bug in the injector cannot break the rule.
- **Path validation:** must be absolute, must not contain `..`, and must be inside an allowed root (see open question Q3 for the list).
- If `mtime` is given, set it after the write. If it cannot be set, still succeed and report it in the response (open question Q4).
- Errors: `not_found`, `path_invalid`, `path_exists`, `inject_failed`.

### 3.3 `report`

Returns the current state of one container.

Response (200):

| Field | Type | Notes |
| --- | --- | --- |
| `container_id` | string |  |
| `identity_id` | string |  |
| `state` | string | `starting`, `running`, `destroying` |
| `created_at` | string | ISO 8601 |
| `uptime_s` | integer |  |
| `resources` | object | `cpu_pct`, `mem_bytes`, `disk_bytes`, `processes` |

Behavior:

- The HTTP response is a snapshot, mainly for debugging and for D.
- Resource counters are also **published as events** on the event bus, using D's envelope (see section 6). Events go one way, so consumers do not have to poll.
- Errors: `not_found`.

### 3.4 `destroy`

Saves the evidence and deletes the container.

Response (200):

| Field | Type | Notes |
| --- | --- | --- |
| `destroyed` | boolean | `true` also when the container was already gone |
| `diff_saved` | boolean | `false` if saving the overlay diff failed |

Behavior, in this order:

1. Mark the container `destroying`. Refuse new `inject` calls (`not_found`style error with state `destroying`).
2. Publish the final events and save the disk-overlay diff.
3. Delete the container. **Delete even if the diff fails**, and report `diff_saved: false` plus an error event.
4. Publish a `destroyed` event.
- **Idempotent.** Destroying a container that is already gone returns ok. Retries are safe.
- Errors: `destroy_failed` (only if the delete itself fails after retries).

## 4. Identifiers

| ID | Owner | Format | Notes |
| --- | --- | --- | --- |
| `identity_id` | A (registry) | opaque string | The Backend stores it but never parses it |
| `container_id` | B | `decoy-` + 8 hex chars | Same as the Incus instance name (valid hostname characters only) |
| `session_id` | Edge (A) | opaque string | Not created by the Backend. Events from the Backend carry `identity_id` and `container_id`; D joins them with sessions. |

## 5. Errors

All errors return JSON:

```json
{ "error": { "code": "pool_empty", "message": "no warm container available", "retryable": true } }
```

| Code | HTTP | When | Retryable |
| --- | --- | --- | --- |
| `pool_empty` | 503 | No warm container available and creating one failed or timed out | yes |
| `allocate_failed` | 502 | The container was created but did not become reachable | yes |
| `not_found` | 404 | Unknown `container_id`, or container is being destroyed | no |
| `path_invalid` | 422 | Path not absolute, contains `..`, or outside the allowed roots | no |
| `path_exists` | 409 | Target file already exists (injection only adds) | no |
| `inject_failed` | 502 | The push or a follow-up step failed | yes |
| `destroy_failed` | 500 | The delete failed after retries | yes |

Fail-safe rule for callers: if `allocate` fails, the gate must **not** open (as in the proposal: if routing fails, the gate never opens).

## 6. Events published by the Backend

Events use D's envelope:

`event_id, ts, session_id, identity_id, door, type, payload, schema_version`

The Backend is not part of a session or a door, so `session_id` and `door` are `null` or a fixed value (open question Q5, ask D).

| `type` | When | Payload |
| --- | --- | --- |
| `container.allocated` | After `allocate` succeeds | `container_id`, `reused` |
| `container.injected` | After `inject` succeeds | `container_id`, `path`, `mode`, `owner` |
| `container.resources` | Periodically while running | `cpu_pct`, `mem_bytes`, `disk_bytes`, `processes` |
| `container.diff_saved` | Overlay diff stored | `container_id`, location |
| `container.destroyed` | After delete | `container_id`, `diff_saved` |
| `container.error` | Any failure above | `container_id`, `code`, `message` |

Open question for D: does the seen-ledger need any event from the Backend? In the proposal it is built from proxy events (paths listed, files read, pages served), so the Backend probably emits none. Confirm rather than build something no one consumes.

## 7. Lifecycle and limits

- One container per identity.
- Resource caps per container (profile): 2 CPU, 1 GiB RAM, 512 processes, 5 GiB disk.
- Session limits (idle about 15 minutes, hard cap 2 hours) are enforced by the proxies in A's design. The Backend `destroy` is what they call. The controller should also enforce the 2-hour hard cap as a backstop (open question Q6).
- Hard caps on number of containers (value to be set with A in `gate.yaml`).

## 8. Open questions and approvals

| # | Question | Ask | Proposed answer |
| --- | --- | --- | --- |
| Q1 | What does A need in the allocate request beyond `identity_id` (login user, the credential used)? Phase 2 sets the user's password at allocation. Who supplies it? | A | Start with `identity_id` only; extend when A confirms |
| Q2 | How does the proxy authenticate its second SSH connection? | A | Controller installs the proxy's public key at allocation |
| Q3 | Allowed path roots for `inject`, and owner of injected files | C | `/home`, `/opt`, `/var/www`, `/srv`, `/tmp` (to be confirmed with the filesystem layout) |
| Q4 | Can `mtime` be set on pushed files? What does `ctime` show? | B (Task 4 spike) | Best effort; document that ctime cannot be backdated |
| Q5 | Which values for `session_id` and `door` in Backend events? | D | `null` |
| Q6 | Does the controller enforce the 2-hour hard cap as a backstop? | A, B | Yes |
| Q7 | Does the seen-ledger need any Backend event? | D | No |

## 10. Change log

| Version | Date | Change |
| --- | --- | --- |
| 0.1 | 2026-11-30 | First draft | 