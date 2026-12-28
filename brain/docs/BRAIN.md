# Brain contract (v0.2 draft, owner: Fares)

Approval: D (streams, profile, action fields, goal values, llm_call) - approved (2026-12-14). C (artifact side) - answers folded in, final review pending.

## Hardware
The team runs `LLM_PROVIDER=stub` during development. Local baseline **H1 (`qwen3:8b` via Ollama)** is confirmed from benchmarks in `brain/docs/MODEL_TESTING.md`, with **`gemini-3.5-flash-lite` (`api`)** as the demo backup. Per-task timeouts in `brain/llm.py` are tuned from measured H1 warm latencies.

## What the Brain gets from D
D confirmed these (documented in `common/EVENTS.md`). Raw text is in the event payload: `command` (SSH), `path` plus `query` (web), `body` (POST).

| Need | Status |
|---|---|
| Raw command or request text | Available now |
| MITRE technique ID, goal hint, rule confidence (0 to 1) per event, and a marker for events no rule could label | Available now via `event_labelled` events on the `events` stream (`observability/rules.py` and `observability/labeller.py`, PR #21). No new stream. |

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
| `environment` | string (1 to 40 characters, no control characters) | **yes** | What the attacker thinks the host is, for example `linux_server`. Not shown on D's dashboard. |
| `confidence` | number from 0 to 1 | **yes** | Lower of the rule score and the LLM score. The decoy starts adapting at about 0.6. |
| `events_seen` | integer, 0 or more | **yes** | Number of labelled events used to build this profile. Counted by the Brain. |

### How confidence and events_seen are worked out (agreed with D)
- D gives every labelled event one rule confidence from 0 to 1. The Brain combines them, D does not.
- Rule score: events whose goal hint matches the profile goal add up as independent evidence, `1 - (1-c1)(1-c2)...`, then the result is multiplied by (matching events / labelled events). Mixed behaviour therefore scores lower. Code: `brain/confidence.py`.
- `confidence` = lower of the rule score and the LLM's own score. The Brain does this merge.
- `events_seen` = labelled events used in this profile. The Brain counts it.
- Verified against D's rules in `brain/tests/test_confidence.py`.

## Action
Output of the `propose_action` task. The LLM only picks one action from the list, and code runs it.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.2"`) | Which version of this contract the action follows. |
| `action` | one of `add_file`, `plant_honeytoken`, `raise_realism`, `flag_for_soc` | **yes** | What to do next. |
| `rationale` | string (1 to 300 characters, no control characters) | **yes** | Short reason for the choice. Used for logs and the SOC summary. D's dashboard escapes it because the LLM writes it. |
| `severity` | one of `low`, `medium`, `high` | only for `flag_for_soc` | How serious the alert is. Rejected on any other action. |
| `artifact_type` | `ArtifactType` enum (see below) | for `add_file`, `plant_honeytoken`, `raise_realism` | Which artifact template/format to produce. Rejected on `flag_for_soc`. `plant_honeytoken` only accepts credential-bearing types (`aws_credentials`, `env_backup`, `ssh_config_or_note`, `ops_script`, or deferred `api_key_record`). |

### `ArtifactType` values
- Active file types (Phase 1+): `aws_credentials`, `env_backup`, `ssh_config_or_note`, `ops_script`, `internal_note`, `customer_invoice_export`, `backup_manifest_or_log`.
- Deferred DB type (Phase 2/3): `api_key_record` (uses a separate DB-row schema once the host-side DB insert channel is ready).

## Generated Artifact
Output of the `generate_artifact` task. Unknown fields are rejected. Use one `target_path` instead of separate filename and path fields so they cannot contradict each other.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.2"`) | Which version of this contract the artifact follows. |
| `artifact_type` | `ArtifactType` | **yes** | Must match the action's `artifact_type`. |
| `target_path` | string | **yes** | Normalized absolute POSIX path inside `/home/`, `/opt/`, `/var/www/`, `/srv/`, or `/tmp/` (no `..`, `.`, `//`, trailing `/`, control characters, or `/.ssh/authorized_keys`). |
| `content` | string (non-empty) | **yes** | UTF-8 text (1 B to 5 MiB, no NUL bytes). When `honeytoken_kind` is set (`plant_honeytoken`), must contain literal `{{HONEYTOKEN}}`; when `honeytoken_kind` is omitted, must NOT contain `{{HONEYTOKEN}}`. |
| `honeytoken_kind` | one of `aws_key`, `internal_api_key`, `ssh_key`, `callback_url`, `deploy_credential` | when `action == "plant_honeytoken"` | Tells C's injector which token kind to register before substituting `{{HONEYTOKEN}}`. For `callback_url`, Brain emits bare `{{HONEYTOKEN}}` (no `http://`/`https://` prefix) and the injector supplies the full callback URL. |
| `owner` | string | no | Valid container account (`deploy`, `admin`, `backup`, `mfahmy`, `yadel`, `hsherif`, `knabil`, `alotfy`, `portal`, `root`). Injector fills defaults if omitted. |
| `group` | string | no | Same allowed accounts as `owner`. Injector fills defaults if omitted. |
| `mode` | string | no | 4-digit octal string without setuid/setgid (e.g. `"0600"`, `"0640"`, `"0644"`, `"0750"`). |
| `mtime` | datetime with timezone | no | UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`), on or after referenced dates and on or before `last_sync_at`. |
| `referenced_entities` | object | no | Lists of `staff_usernames`, `customer_codes`, `project_codes`, and `hosts` cited in `content`. |

Secret hygiene rules: never use real provider prefixes (`AKIA`, `ghp_`, `sk-`, `xoxb-`; use `VSLK` for AWS-style keys and `vsk_live_` for internal API keys), never name the local portal database engine on `alex-app01`, and never write `fake`, `decoy`, `honeypot`, `canary`, or `placeholder` in generated content.

### Prompt inputs for `generate_artifact`
- From `AttackerProfile`: `goal`, `target_keywords`, `environment`, `domain`, `skill_level`, `actor_type`, `confidence`.
- From action and session wrapper: `action`, `rationale`, `honeytoken_kind` (when planting), `login_user` (`deploy`, `admin`, or `backup`).
- From C's read-only context helper:
  - Universe slice (`company.json`): `identity`, `sites`, `departments`, `hosts`, `staff`, `service_accounts` (metadata only), `projects`, anchor `customers`, `services`, `cloud`, `timeline`, `patterns`, `vocabulary`, `forbidden`.
  - World State slice (per session): `last_sync_at`, `source_host`, `login_user`, `existing_paths`, `frozen_paths`, `frozen_db_scopes`, `reference_samples`.

## Unlabelled Event Reasoning (`reason_unlabelled`)
Output of the `reason_unlabelled` task when D's rules could not match an event (`labelled: false`). Unknown fields are rejected.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.2"`) | Which version of this contract the output follows. |
| `technique_id` | string or `null` | no | Best-matching MITRE ATT&CK technique ID (`T####` or `T####.###`), or `null` if unknown. |
| `goal_hint` | one of `credential_hunting`, `reconnaissance`, `data_theft`, `unknown` | **yes** | Guessed goal hint for the unlabelled event. |
| `confidence` | number from 0 to 1 | **yes** | Model confidence in the guess. |

## SOC Summary (`soc_summary`)
Output of the `soc_summary` task. Unknown fields are rejected.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.2"`) | Which version of this contract the summary follows. |
| `headline` | string (1 to 200 characters) | **yes** | One-sentence plain-English summary of the session. |
| `goal` | one of `credential_hunting`, `reconnaissance`, `data_theft`, `unknown` | **yes** | Primary attacker goal observed in the session. |
| `key_events` | list of strings (max 15, 1 to 200 characters each) | **yes** | Short plain-English timeline highlights. Never raw attacker injection strings. |
| `severity` | one of `low`, `medium`, `high` | **yes** | Overall session alert severity. |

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
- Every LLM call goes through `generate()` in brain/llm.py. It never raises, it returns a dict with `status` (`ok`, `fallback` or `error`).
- With `LLM_PROVIDER=stub` the answers come from `brain/fixtures.json` and `brain/fallback_artifacts.json` (for per-type `generate_artifact` scenarios).
- Attacker-controlled text is never copied into the profile or action fields. D's dashboard still escapes `rationale` and `target_keywords`.
- Changing the format means bumping schema_version, via a reviewed PR.

## Redis Streams
| Stream | Written by | Read by |
|---|---|---|
| events | Brain (`llm_call`) | ingest, rules, Brain (reads `event_labelled`, `session_started`, `session_ended`, `gate_decision`, `honeytoken_planted`, `honeytoken_used`), dashboard |
| profiles | Brain | dashboard, injector |
| actions | Brain | dashboard, injector |

Each message holds one field named `data`. On `events` it contains an event matching `common/EVENTS.md`. On `profiles` and `actions` it contains a `ProfileMessage` or `ActionMessage` as JSON.

## HTTP Endpoints (`brain/api.py`, `brain/service.py`, port `8100`)
- **`GET /health`**: returns `200 {"status": "ok", "provider": ..., "model_id": ...}` when healthy, or `503 {"status": "unhealthy", ...}` when the background Redis consumer thread is down or disconnected (used by Edge's `edge/brain_guard.py`).
- **`POST /generate-artifact`**: synchronous artifact generation for Security C's injector.
  - Request: `profile` (`AttackerProfile`), `proposal` (`ProposedAction`), optional `session_id`, `identity_id`, `login_user` (`"deploy" | "admin" | "backup"`), `universe_slice`, `world_state_slice` (`identity_id`, `container_id`, and `table_max_pks` are stripped before prompting), `attacker_data`, `honeytoken_kind`.
  - Response: `{"status": "ok" | "skipped", "artifact": GeneratedArtifact | null, "used_fallback": bool, "source": str, "error": str | null}`.