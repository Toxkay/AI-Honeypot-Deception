# Brain contract (v0.1 draft, owner: Fares)

## Profile
Output of the `profile_update` task. Unknown fields are rejected.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.1"`) | Which version of this contract the profile follows. |
| `actor_type` | one of `bot`, `human`, `ai_agent`, `unknown` | **yes** | What kind of attacker the behavior looks like. |
| `goal` | one of `credential_hunting`, `reconnaissance`, `data_theft`, `unknown` | **yes** | What the attacker is hunting. Drives what bait is generated. |
| `target_keywords` | list of strings (max 10, 40 characters each) | **yes** | Short words for what the attacker is looking for, for example `aws`, `.ssh`. Never raw attacker text. |
| `skill_level` | one of `low`, `medium`, `high`, `unknown` | **yes** | How experienced the attacker seems. |
| `domain` | one of `web`, `network`, `both` | **yes** | Which door the attacker used. |
| `environment` | string (max 40 characters) | **yes** | What the attacker thinks the host is, for example `linux_server`. |
| `confidence` | number from 0 to 1 | **yes** | Lower of the rule score and the LLM score. The decoy starts adapting at about 0.6. |
| `events_seen` | integer, 0 or more | **yes** | How many events the profile is based on. |

## Action
Output of the `propose_action` task. The LLM only picks one action from the list, and code runs it.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string | no (defaults to `"0.1"`) | Which version of this contract the action follows. |
| `action` | one of `add_file`, `plant_honeytoken`, `raise_realism`, `flag_for_soc` | **yes** | What to do next. |
| `rationale` | string (max 300 characters) | **yes** | Short reason for the choice. Used for logs and the SOC summary. |

## Rules
- Models are in brain/contracts.py. Unknown fields are rejected.
- Every LLM call goes through `generate()` in brain/llm_stub.py. It never raises, it returns a dict with `status` (`ok`, `fallback` or `error`).
- With `LLM_PROVIDER=stub` the answers come from brain/fixtures.json.
- Attacker-controlled text is never copied into the profile or action fields.
- Changing the format means bumping schema_version, via a reviewed PR.

## Redis Streams
| Stream | Written by | Read by |
|---|---|---|
| profiles | Brain | dashboard, injector |
| actions | Brain | injector |

Each message holds one field named `data`, containing the profile or action as JSON.
