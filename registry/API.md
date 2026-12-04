# Registry API Contract (v0.1, owner: Security A)

## 1. Purpose and rules

The Registry (`registry/`) is a FastAPI service backed by a single SQLite
database (`registry.db`). It is the sole owner of `registry.db`—the SSH and Web
proxies talk to it over HTTP and never open `registry.db` directly.

Rules:

1. **Register before planting.** `POST /credentials/issue` commits the generated
   credential to `registry.db` before returning it to the Web proxy for `/.env`.
2. **Idempotent per visitor.** Repeat `POST /credentials/issue` calls with the
   same `visitor_key` return the same active credential so `/.env` stays identical.
3. **Never accept `root`.** `POST /auth/check` always rejects `username == "root"`.
4. **Strong signals only for identity merging.** Generated credentials link
   visits (`links_identity: true`) to the same `identity_id`. Fixed bait pairs
   (`bait_fixed`, `links_identity: false`) and source IPs never merge identities
   on their own. (Temporary Phase 1 fallback may bind an unlinked `identity_id`
   only when explicitly configured, and never merges `bait_fixed` across sessions.)
5. **Append-only credential history.** Expired credentials transition to
   `status = "expired"` and are never deleted.

## 2. Endpoints

### `GET /health`

Response (`200`):

```json
{ "status": "ok" }
```

### `POST /credentials/issue`

Called by the Web proxy when serving `/.env`.

Request:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `visitor_key` | string | no | Cookie or Edge visitor token for idempotent repeat `/.env` responses. If omitted, a new credential is issued. |
| `source_ip` | string | yes | Attacker source IP (recorded for telemetry, never used to merge identities). |
| `username` | string | no | Defaults to `generated_credentials.username` in `gate.yaml` (`deploy`). |

Response (`200`):

```json
{
  "identity_id": "id-4a91f20c3b8e1104",
  "username": "deploy",
  "password": "aB9k...14chars",
  "status": "active",
  "created_at": "2026-12-04T08:30:00Z",
  "expires_at": "2026-12-05T08:30:00Z",
  "reused": false
}
```

### `POST /auth/check`

Called by the SSH proxy and Web proxy on login.

Request:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `username` | string | yes | Submitted login username |
| `password` | string | yes | Submitted password |
| `door` | string | yes | `"ssh"` or `"web"` |
| `source_ip` | string | yes | Attacker source IP |
| `visitor_key` | string or null | no | Optional visitor/cookie token |

Evaluation order:

1. If `username` is in `denied_users` (`root`) -> `allowed: false`, `reason: "denied_user"`.
2. Check active, unexpired generated credentials in `registry.db` matching
   `(username, password)` where `door` is in `generated_credentials.doors` ->
   `allowed: true`, `kind: "generated"`, `links_identity: true`, returns the
   linked `identity_id`.
3. Check `bait_fixed` entries in `edge/gate.yaml` matching `(username, password)`
   and `door` -> `allowed: true`, `kind: "bait_fixed"`, `links_identity: false`,
   issues a fresh unlinked `identity_id` in `identities`.
4. Otherwise -> `allowed: false`, `reason: "invalid_credentials"`.

Response (`200`):

```json
{
  "allowed": true,
  "reason": "matched_generated",
  "kind": "generated",
  "links_identity": true,
  "identity_id": "id-4a91f20c3b8e1104"
}
```

When denied (`allowed: false`), `kind` and `identity_id` are `null`, and
`links_identity` is `false`.

### `POST /identities/{identity_id}/expire`

Called when a decoy container is destroyed (or manually expired). Marks all
`active` credentials for `identity_id` as `expired` (`expired_at = now`).
Idempotent; returns `404` only if `identity_id` does not exist.

Response (`200`):

```json
{
  "identity_id": "id-4a91f20c3b8e1104",
  "expired_count": 1
}
```

### `GET /identities/{identity_id}`

Returns identity metadata and credential status summaries (never returns raw
passwords). Returns `404` if unknown.

Response (`200`):

```json
{
  "identity_id": "id-4a91f20c3b8e1104",
  "kind": "generated",
  "source_ip": "203.0.113.10",
  "created_at": "2026-12-04T08:30:00Z",
  "credentials": [
    {
      "credential_id": "cred-8f12a901",
      "username": "deploy",
      "status": "active",
      "created_at": "2026-12-04T08:30:00Z",
      "expires_at": "2026-12-05T08:30:00Z",
      "expired_at": null,
      "last_used_at": null
    }
  ]
}
```

## 3. SQLite schema (`registry.db`)

- `identities (identity_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source_ip TEXT NOT NULL, created_at TEXT NOT NULL)`
- `credentials (credential_id TEXT PRIMARY KEY, identity_id TEXT NOT NULL REFERENCES identities(identity_id), visitor_key TEXT, username TEXT NOT NULL, password TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, expired_at TEXT, last_used_at TEXT)`
