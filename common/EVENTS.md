# Event contract (v1.0, owner: Karim)

## Envelope
Every event has these fields. Unknown fields are rejected.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `event_id` | string | no (auto-filled) | Unique ID of this one event. A random UUID is created if you do not give one. |
| `ts` | datetime with timezone | no (auto-filled) | When the event happened, in UTC. The timezone is mandatory. A time without a timezone is rejected. |
| `session_id` | string or `null` | no | Which attacker session this belongs to. `null` before a session exists. |
| `identity_id` | string or `null` | no | Which attacker identity this belongs to. `null` until the identity is known. |
| `door` | one of `ssh`, `web`, `internal` | **yes** | Where the event came from. |
| `type` | one of `ssh_auth_attempt`, `ssh_command`, `web_request`, `web_post_body`, `credential_issued`, `container_allocated`, `container_destroyed`, `llm_call`, `honeytoken_used`, `session_started`, `session_ended`, `gate_decision`, `capacity_denied`, `ip_blocked`, `container_error`, `container_resources` | **yes** | What kind of event it is. |
| `payload` | object (key-value data) | no (defaults to `{}`) | The details of the event. The content depends on `type`. |
| `schema_version` | string | no (defaults to `"1.0"`) | Which version of this contract the event follows. |

## Rules
- Events are JSON, validated by common/events.py.
- ts is UTC. door is ssh, web or internal.
- session_id and identity_id may be null until known.
- Attacker-controlled text only ever goes inside payload, never in other fields.
- Changing the format means bumping schema_version, via a reviewed PR.
- Adding an event type means two things in the same PR: add it to `EventType` in common/events.py and add its row below. The version is bumped only when the envelope itself changes (a field added, removed or renamed) or when a type is removed or changes meaning.
- The envelope above is for the `events` stream only. The `profiles` and `actions` streams carry the Brain's own wrapper (see "Redis Streams").

## Event types and payloads
The code checks the envelope. The payload keys below are the agreed contract between producers and readers. Producers must send the required keys. Optional keys may be left out. Items marked (proposal) are waiting for the producer to confirm.

### Edge and registry (owner of the producers: Sonosy)
Optional keys such as `hassh`, `tls_fingerprint`, `likely_bot` and `is_returner` are Tier 0 signals. They are present only when the Edge could observe them.

| `type` | `door` | When | Required keys | Optional keys |
|---|---|---|---|---|
| `ssh_auth_attempt` | `ssh` | Every login attempt at the SSH front door, allowed or not (one event per attempt) | `username`, `allowed`, `reason` | `credential_kind` (proposal), `src_ip`, `hassh`, `client_version`, `offered_pubkey_fingerprints`, `likely_bot`, `is_returner` |
| `ssh_command` | `ssh` | The attacker sent a command | `command` | `cwd` (the proxy cannot track the shell's folder reliably, so it is usually absent), `mode` (`exec` or `shell`), `interval_ms` |
| `web_request` | `web` | An HTTP request reached the web proxy | `method`, `path` | `query`, `status_code`, `redirect_location`, `src_ip`, `user_agent` (proposal), `tls_fingerprint` |
| `web_post_body` | `web` | A POST body was captured | `path`, `body` (cut to 4 KiB) | |
| `credential_issued` | `web` | The registry created a generated credential | `username`, `source_ip` | |
| `session_started` | `ssh`, `web` | A proxied session begins after the gate passes | `src_ip`, `username`, `credential_kind` (`bait_fixed` or `generated`), `container_id` | `hassh` (SSH), `tls_fingerprint` (web), `is_returner`, `likely_bot` |
| `session_ended` | `ssh`, `web` | A proxied session ends | `reason` (`idle_timeout`, `hard_cap`, `client_disconnect`, `proxy_error` or `brain_error`), `duration_s` | `likely_bot` (SSH) |
| `gate_decision` | `ssh`, `web` | The gate's verdict on both doors, after the rate limit, the root check, registry authentication and the container cap checks | `decision` (`allow` or `deny`), `reason`, `username`, `credential_kind`, `src_ip` | |
| `capacity_denied` | `ssh`, `web` | Login was valid but no container could be given (cap reached, `pool_empty` or `allocate_failed`) | `src_ip`, `username`, `reason`, `error_code` | |
| `ip_blocked` | `ssh`, `web` | The rate limit blocked an IP | `src_ip`, `failures_in_window`, `block_duration_s` | |

Pre-auth probes and redirects keep `identity_id` = `null` on purpose, so unauthenticated scans do not create identities or containers. The seen-ledger only records events that carry an `identity_id`.

### Controller (owner of the producer: Toxkay)
All controller events have `door` = `internal` and `session_id` = `null`. The Edge creates sessions, the controller never does.

| `type` | When | Required keys | Optional keys |
|---|---|---|---|
| `container_allocated` | After `allocate` succeeds. Also sent again when an existing container is reused (`reused` is `true`), which is not a new container. | `container_id`, `reused` | |
| `container_destroyed` | After the container is deleted | `container_id`, `diff_saved` | |
| `container_error` | A destroy or an evidence save failed | `container_id`, `operation`, `message` (proposal) | |
| `container_resources` | Periodic resource snapshot (Phase 2). Toxkay chooses the interval. | `container_id`, `cpu_pct`, `mem_bytes`, `disk_bytes`, `processes` | |

### Brain (owner of the producer: Fares)
| `type` | `door` | When | Required keys | Optional keys |
|---|---|---|---|---|
| `llm_call` | `internal` | One event per call to the LLM layer. `session_id` (and `identity_id`) are set when the call belongs to a session. The payload never holds prompt text or attacker text. | `task` (`profile_update`, `propose_action`, `generate_artifact`, `reason_unlabelled` or `soc_summary`), `status` (`ok`, `fallback` or `error`), `source` (`stub`, `ollama`, `api` or `cache`), `model_id`, `prompt_version`, `latency_ms` | `error_kind` (`timeout`, `schema_invalid`, `provider_error`, `circuit_open` or `unknown_task`; never a raw error message) |

### Not defined yet
`honeytoken_used` is an allowed type, but its payload keys will be written when the honeytoken callback starts producing it.

## Goal values
The Brain's profile `goal` and the rules' `goal_hint` (Phase 2) use exactly these values, so a hint can be compared with the profile:

`credential_hunting`, `reconnaissance`, `data_theft`, `unknown`

## Redis Streams
| Stream | Written by | Read by |
|---|---|---|
| events | proxies, registry, controller, capture, Brain (`llm_call`) | ingest, rules, dashboard |
| profiles | Brain | dashboard, injector |
| actions | Brain | injector |

Every message holds one field named `data`, with JSON inside.

- **`events`:** the JSON is one event in the envelope above.
- **`profiles` and `actions`:** the JSON is the Brain's wrapper. It is defined in `brain/BRAIN.md` (owner: Fares), and that file is the authority. In short: `schema_version` (the wrapper's own version, `"0.2"` for now), `session_id` and `identity_id` (both required), `ts` (UTC, timezone required), and either `profile` (on `profiles`) or `proposal` (on `actions`). A `flag_for_soc` proposal carries a `severity` (`low`, `medium` or `high`).
- The dashboard reads `profiles` and `actions` through its own consumer group. It escapes `rationale` and `target_keywords`, because the LLM writes them.

## Change log
| Date | Change |
|---|---|
| 2026-12-14 | Defined `llm_call` (Fares). Added the goal values. Added Sonosy's optional Tier 0 keys. `src_ip`, `query`, `status_code` and `redirect_location` confirmed by Sonosy. Described the `profiles` and `actions` message format. Envelope `type` list now matches the code. The envelope did not change, so the version stays 1.0. |
| 2026-12-11 | Added the types `session_started`, `session_ended`, `gate_decision`, `capacity_denied`, `ip_blocked` (Sonosy), `container_error`, `container_resources` (Toxkay). Documented payload keys for every type. |
| 2026-12-01 | First version: the 8-field envelope, 9 event types, Redis Streams. |
