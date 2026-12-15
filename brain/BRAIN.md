# Brain contract (v0.2 draft, owner: Fares)

Approval: D (streams, profile, action fields, goal values, llm_call) - approved (2026-12-14). C (artifact side) - pending.

## Hardware
The team runs `LLM_PROVIDER=stub` for now. E tests local LLMs first and picks a hardware profile (H0 to H3) from the results. Teammates download the chosen model only after that. Until then every timeout in the LLM layer is a placeholder.

## What the Brain gets from D
D confirmed these. Raw text is in the event payload: `command` (SSH), `path` plus `query` (web), `body` (POST).

| Need | Status |
|---|---|
| Raw command or request text | Available now |
| MITRE technique ID, goal hint, rule confidence (0 to 1) per event, and a marker for events no rule could label | Not built yet. D builds the rules in Phase 2 and agrees the exact payload keys with the Brain then. No new stream. |

## Profile
Output of the `profile_update` task. Unknown fields are rejected.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.2"`) | Which version of this contract the profile follows. |
| `actor_type` | one of `bot`, `human`, `ai_agent`, `unknown` | **yes** | What kind of attacker the behavior looks like. |
| `goal` | one of `credential_hunting`, `reconnaissance`, `data_theft`, `unknown` | **yes** | What the attacker is hunting. Drives what bait is generated. |
| `target_keywords` | list of strings (max 10, 40 characters each) | **yes** | Short words for what the attacker is looking for, for example `aws`, `.ssh`. Never raw attacker text. |
| `skill_level` | one of `low`, `medium`, `high`, `unknown` | **yes** | How experienced the attacker seems. |
| `domain` | one of `web`, `network`, `both` | **yes** | Which door the attacker used. |
| `environment` | string (max 40 characters) | **yes** | What the attacker thinks the host is, for example `linux_server`. Not shown on D's dashboard. |
| `confidence` | number from 0 to 1 | **yes** | Lower of the rule score and the LLM score. The decoy starts adapting at about 0.6. |
| `events_seen` | integer, 0 or more | **yes** | Number of labelled events used to build this profile. Counted by the Brain. |

### How confidence and events_seen are worked out (agreed with D)
- D gives every labelled event one rule confidence from 0 to 1. The Brain combines them, D does not.
- Rule score: events whose goal hint matches the profile goal add up as independent evidence, `1 - (1-c1)(1-c2)...`, then the result is multiplied by (matching events / labelled events). Mixed behaviour therefore scores lower. Code: `brain/confidence.py`.
- `confidence` = lower of the rule score and the LLM's own score. The Brain does this merge.
- `events_seen` = labelled events used in this profile. The Brain counts it.
- To be checked against real data once D's rules exist.

## Action
Output of the `propose_action` task. The LLM only picks one action from the list, and code runs it.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.2"`) | Which version of this contract the action follows. |
| `action` | one of `add_file`, `plant_honeytoken`, `raise_realism`, `flag_for_soc` | **yes** | What to do next. |
| `rationale` | string (max 300 characters) | **yes** | Short reason for the choice. Used for logs and the SOC summary. D's dashboard escapes it because the LLM writes it. |
| `severity` | one of `low`, `medium`, `high` | only for `flag_for_soc` | How serious the alert is. Rejected on any other action. |

## Stream messages
The profile and the action are wrapped before they go on a stream, so readers know whose they are. The LLM never writes these fields, the Brain code adds them.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.2"`) | Contract version of the wrapper. |
| `session_id` | string | **yes** | Which attacker session. |
| `identity_id` | string | **yes** | Which attacker identity. |
| `ts` | datetime with timezone | no (auto-filled, UTC) | When the Brain produced it. A time without a timezone is rejected. |
| `profile` (ProfileMessage) or `proposal` (ActionMessage) | object | **yes** | The profile or the action above. |

## Agreed with D (documented in `common/EVENTS.md`)

### Goal values
D's rules (`goal_hint`) and the Brain's profile `goal` both use these exact values:
`credential_hunting`, `reconnaissance`, `data_theft`, `unknown`.

### `llm_call` event payload
The Brain sends one `llm_call` event per call to the LLM layer on the `events` stream. `door` is `internal`. `session_id` and `identity_id` are set when the call belongs to a session. The payload never contains prompt text or attacker text.

| Key | Required | Meaning |
|---|---|---|
| `task` | yes | One of `profile_update`, `propose_action`, `generate_artifact`, `reason_unlabelled`, `soc_summary` |
| `status` | yes | `ok`, `fallback` or `error` |
| `source` | yes | `stub`, `ollama`, `api` or `cache` |
| `model_id` | yes | Model name, or `stub` |
| `prompt_version` | yes | Version of the prompt file used |
| `latency_ms` | yes | How long the call took |
| `error_kind` | no | `timeout`, `schema_invalid`, `provider_error`, `circuit_open` or `unknown_task`. Never a raw error message. |

## Rules
- Models are in brain/contracts.py. Unknown fields are rejected.
- Every LLM call goes through `generate()` in brain/llm_stub.py. It never raises, it returns a dict with `status` (`ok`, `fallback` or `error`).
- With `LLM_PROVIDER=stub` the answers come from brain/fixtures.json.
- Attacker-controlled text is never copied into the profile or action fields. D's dashboard still escapes `rationale` and `target_keywords`.
- Changing the format means bumping schema_version, via a reviewed PR.

## Redis Streams
| Stream | Written by | Read by |
|---|---|---|
| events | Brain (`llm_call`) | ingest, rules, dashboard |
| profiles | Brain | dashboard, injector |
| actions | Brain | dashboard, injector |

Each message holds one field named `data`. On `events` it contains an event matching `common/EVENTS.md`. On `profiles` and `actions` it contains a `ProfileMessage` or `ActionMessage` as JSON.