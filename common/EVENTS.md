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
| `type` | one of `ssh_auth_attempt`, `ssh_command`, `web_request`, `web_post_body`, `credential_issued`, `container_allocated`, `container_destroyed`, `llm_call`, `honeytoken_used` | **yes** | What kind of event it is. |
| `payload` | object (key-value data) | no (defaults to `{}`) | The details of the event. The content depends on `type`. |
| `schema_version` | string | no (defaults to `"1.0"`) | Which version of this contract the event follows. |

## Rules
- Events are JSON, validated by common/events.py.
- ts is UTC. door is ssh, web or internal.
- session_id and identity_id may be null until known.
- Attacker-controlled text only ever goes inside payload, never in other fields.
- Changing the format means bumping schema_version, via a reviewed PR.

## Redis Streams
| Stream | Written by | Read by |
|---|---|---|
| events | proxies, registry, controller, capture | ingest, rules, dashboard |
| profiles | Brain | dashboard, injector |
| actions | Brain | injector |

Each message holds one field named `data`, containing the event as JSON.
