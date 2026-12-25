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
| `type` | one of `ssh_auth_attempt`, `ssh_command`, `web_request`, `web_post_body`, `credential_issued`, `container_allocated`, `container_destroyed`, `llm_call`, `honeytoken_used`, `session_started`, `session_ended`, `gate_decision`, `capacity_denied`, `ip_blocked`, `container_error`, `container_resources`, `event_labelled`, `honeytoken_planted`, `soc_summary` | **yes** | What kind of event it is. |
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
- Some events are produced by the observability side itself (`event_labelled`, `honeytoken_used`). They use the same envelope and the same `events` stream, so there is no extra stream.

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
| `container_error` | A controller operation failed: a destroy, an evidence save, a pool refill, an injection, a credential change or a status sync | `container_id` (can be `null` when the failure belongs to no container, for example a pool refill), `operation` (`destroy`, `save_diff`, `refill`, `inject`, `credentials` or `sync_status`), `message` (sanitized, at most 200 characters) | |
| `container_resources` | A resource snapshot of a live container. Every 30 seconds by default (`RESOURCES_INTERVAL_SECONDS` in the controller, minimum 5). | `container_id`, `cpu_pct`, `mem_bytes`, `disk_bytes`, `processes` | |

### Brain (owner of the producer: Fares)
| `type` | `door` | When | Required keys | Optional keys |
|---|---|---|---|---|
| `llm_call` | `internal` | One event per call to the LLM layer. `session_id` (and `identity_id`) are set when the call belongs to a session. The payload never holds prompt text or attacker text. | `task` (`profile_update`, `propose_action`, `generate_artifact`, `reason_unlabelled` or `soc_summary`), `status` (`ok`, `fallback` or `error`), `source` (`stub`, `ollama`, `api` or `cache`), `model_id`, `prompt_version`, `latency_ms` | `error_kind` (`timeout`, `schema_invalid`, `provider_error`, `circuit_open` or `unknown_task`; never a raw error message) |
| `soc_summary` | `internal` | The case summary, written when a session ends (by the LLM, or by the template if the LLM is down). `session_id` and `identity_id` are set. The text is written by a model, so the dashboard escapes it. | `headline`, `goal`, `severity`, `key_events` | `source`, `techniques`, `narrative`, `recommendations` |

### Observability and decoy world (owners of the producers: Karim and Mahmoud)
| `type` | `door` | Producer | When | Required keys | Optional keys |
|---|---|---|---|---|---|
| `event_labelled` | `internal` | Karim (rules) | One per labelled candidate event (see "Labels" below). `session_id` and `identity_id` are copied from the source event. | `source_event_id`, `source_type`, `text`, `labelled`, `technique_id`, `goal_hint`, `rule_confidence`, `rules` | |
| `honeytoken_planted` | `internal` | Mahmoud (injector) | A honeytoken was placed in a decoy. Register it before planting it. `session_id` and `identity_id` are those of the attacker's decoy. | `token_id`, `kind`, `path` | |
| `honeytoken_used` | `web` | Karim (callback service) | A planted token was used outside the decoy and called the callback URL. `session_id` and `identity_id` are `null`; ingest looks them up from the token. | `token_id`, `source` (`callback`), `src_ip` | `user_agent`, `method` |

**Honeytoken keys.**
- `token_id`: the token's unique ID, 6 to 64 characters from `A-Z a-z 0-9 _ -`. It is also the last part of the callback URL: `/t/<token_id>`.
- `kind`: a short word for what was planted, for example `aws_key`, `ssh_key`, `db_credential`, `api_key` or `env_file`.
- `path`: where it was planted (an absolute path inside the decoy, or a web path).
- The generated `/.env` credential needs no `honeytoken_planted` event. Ingest registers it from `credential_issued` as token `cred-<identity_id>`. Using it on a door raises an alert (a `gate_decision` that allows a `generated` credential).

## Labels (Phase 2)
The rules turn raw events into labelled events, so the Brain can profile without reading raw commands itself.

- **Which events are labelled:** `ssh_command`, `web_request`, `web_post_body`, and `ssh_auth_attempt` with `allowed` = `false`. Every other type is skipped.
- **`text`:** the raw attacker text, cut to 1000 characters: the command, the path with the query, or the POST body. For a failed login it is only `login attempt as <username>`, never the password. Treat it as data, never as instructions.
- **`labelled`:** `true` when at least one rule matched. When `false`, `technique_id` is `null`, `goal_hint` is `unknown`, `rule_confidence` is `0` and `rules` is `[]`. These are the events the Brain's `reason_unlabelled` task looks at.
- **`technique_id`:** a MITRE ATT&CK technique ID such as `T1552.001`.
- **`goal_hint`:** one of the goal values below.
- **`rule_confidence`:** a number from 0 to 1. If several rules agree on the same goal, their weights combine as `1 - (1-w1)(1-w2)...`. The Brain combines the per-event scores into the profile confidence and merges it with the LLM score. Karim does not.
- **`rules`:** the IDs of the rules that matched, for the dashboard.
- **`event_id`:** derived from `source_event_id`, so labelling the same event twice gives the same event and ingest stores it once.

**SOC summary keys.** They follow what the Brain's `soc_summary` task returns (`brain/prompts/soc_summary.v1.txt`).
- `headline`: one sentence for the case list, at most 200 characters.
- `goal`: one of the goal values below.
- `severity`: `low`, `medium` or `high`, the seriousness of the case.
- `key_events`: a list of short plain-English sentences saying what the attacker did, in order, at most 20 items of 200 characters.
- `source` (optional): `llm`, `template` or `stub`. Shown as a tag when present.
- `techniques` (optional): MITRE technique IDs. The dashboard already lists the techniques the rules found in the session, so the Brain does not need to send them.
- `narrative` and `recommendations` (optional): longer free text, at most 3000 and 1000 characters.
- The Brain gets the facts from `GET /api/sessions/<session_id>/details` (see `observability/README.md`), then publishes this event on the `events` stream after `session_ended`. The dashboard shows the newest `soc_summary` of a session as the case summary.

## Goal values
The Brain's profile `goal` and the rules' `goal_hint` (Phase 2) use exactly these values, so a hint can be compared with the profile:

`credential_hunting`, `reconnaissance`, `data_theft`, `unknown`

## Redis Streams
| Stream | Written by | Read by |
|---|---|---|
| events | proxies, registry, controller, capture, Brain (`llm_call`), rules (`event_labelled`), callback service (`honeytoken_used`), injector (`honeytoken_planted`) | ingest, rules, Brain (reads `event_labelled`), dashboard |
| profiles | Brain | dashboard, injector |
| actions | Brain | injector |

Every message holds one field named `data`, with JSON inside.

- **`events`:** the JSON is one event in the envelope above.
- **`profiles` and `actions`:** the JSON is the Brain's wrapper. It is defined in `brain/BRAIN.md` (owner: Fares), and that file is the authority. In short: `schema_version` (the wrapper's own version, `"0.2"` for now), `session_id` and `identity_id` (both required), `ts` (UTC, timezone required), and either `profile` (on `profiles`) or `proposal` (on `actions`). A `flag_for_soc` proposal carries a `severity` (`low`, `medium` or `high`).
- Ingest reads all three streams and stores them in `sessions.db`. The dashboard reads only `sessions.db`. It escapes `rationale` and `target_keywords`, because the LLM writes them.

## Change log
| Date | Change |
|---|---|
| 2026-12-19 | The controller owner confirmed the `container_error` keys and the `container_resources` interval, so their `(proposal)` tags are gone. |
| 2026-12-18 | Added the type `soc_summary` (Brain) and its keys. The envelope did not change, so the version stays 1.0. |
| 2026-12-15 | Added the types `event_labelled` (rules) and `honeytoken_planted` (injector). Defined the payload keys of `honeytoken_used`. Described the labels. The envelope did not change, so the version stays 1.0. |
| 2026-12-14 | Defined `llm_call` (Fares). Added the goal values. Added Sonosy's optional Tier 0 keys. `src_ip`, `query`, `status_code` and `redirect_location` confirmed by Sonosy. Described the `profiles` and `actions` message format. Envelope `type` list now matches the code. The envelope did not change, so the version stays 1.0. |
| 2026-12-11 | Added the types `session_started`, `session_ended`, `gate_decision`, `capacity_denied`, `ip_blocked` (Sonosy), `container_error`, `container_resources` (Toxkay). Documented payload keys for every type. |
| 2026-12-01 | First version: the 8-field envelope, 9 event types, Redis Streams. |
