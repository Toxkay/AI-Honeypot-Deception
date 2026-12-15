# Registry API Contract (v0.2, owner: Security A)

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
4. **Strong signals only for identity merging.** Identities merge only on strong
   signals (`generated_credential` or a previously recorded `ssh_pubkey`
   fingerprint), linking visits (`links_identity: true`) to the same
   `identity_id`. Medium/weak signals (`web_cookie`, `hassh`,
   `tls_fingerprint`, `source_ip`, `user_agent`, `timing`) and fixed bait pairs
   (`bait_fixed`) never merge identities on their own; they act as
   corroborators to flag returning attackers (`is_returner: true`).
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
| `ssh_pubkey_fingerprints` | list[string] | no | Offered SSH public key SHA256 fingerprints |
| `hassh` | string or null | no | SSH client HASSH MD5 fingerprint |
| `tls_fingerprint` | string or null | no | Web TLS/JA3 fingerprint |
| `user_agent` | string or null | no | HTTP `User-Agent` |
| `timing_bucket` | string or null | no | Optional behavioral timing tag |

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
  "identity_id": "id-4a91f20c3b8e1104",
  "is_returner": true,
  "matched_strong_signals": ["generated_credential"],
  "corroborating_signals": ["source_ip"]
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

### `POST /identities/{identity_id}/signals`

Records Tier 0 signals (`source_ip`, `ssh_pubkey_fingerprints`, `visitor_key`,
`hassh`, `tls_fingerprint`, `user_agent`, `timing_bucket`) against an existing
`identity_id` (used when `/.env` is served or out-of-band telemetry arrives).
Returns `404` if unknown.

Response (`200`):

```json
{
  "identity_id": "id-4a91f20c3b8e1104",
  "recorded_count": 3
}
```

### `GET /identities/{identity_id}`

Returns identity metadata, credential status summaries (never returns raw
passwords), and stored Tier 0 `signals`. Returns `404` if unknown.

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
  ],
  "signals": [
    {
      "signal_kind": "source_ip",
      "signal_strength": "weak",
      "signal_value": "203.0.113.10",
      "door": "web",
      "first_seen_at": "2026-12-04T08:30:00Z",
      "last_seen_at": "2026-12-04T08:30:00Z"
    }
  ]
}
```

## 3. SQLite schema (`registry.db`)

- `identities (identity_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source_ip TEXT NOT NULL, created_at TEXT NOT NULL)`
- `credentials (credential_id TEXT PRIMARY KEY, identity_id TEXT NOT NULL REFERENCES identities(identity_id), visitor_key TEXT, username TEXT NOT NULL, password TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, expired_at TEXT, last_used_at TEXT)`
- `identity_signals (identity_id TEXT NOT NULL REFERENCES identities(identity_id), signal_kind TEXT NOT NULL, signal_strength TEXT NOT NULL, signal_value TEXT NOT NULL, door TEXT NOT NULL, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, PRIMARY KEY (identity_id, signal_kind, signal_value))`
