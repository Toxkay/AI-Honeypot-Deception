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
- Adding an event type means two things in the same PR: add it to `EventType` in common/events.py and add its row below. The version is bumped only when the envelope itself changes (a field added, removed or renamed) or when a type is removed or changes meaning.

## Event types and payloads
The code checks the envelope. The payload keys below are the agreed contract between producers and readers. Producers must send the required keys. Optional keys may be left out. Items marked (proposal) are waiting for the producer to confirm.

### Edge and registry (owner of the producers: Sonosy)

| `type` | `door` | When | Required keys | Optional keys |
|---|---|---|---|---|
| `ssh_auth_attempt` | `ssh` | Every login attempt at the SSH front door, allowed or not (one event per attempt) | `username`, `allowed`, `reason` | `credential_kind`, `src_ip` (proposal) |
| `ssh_command` | `ssh` | The attacker sent a command | `command` | `cwd` (the proxy cannot track the shell's folder reliably, so it is usually absent) |
| `web_request` | `web` | An HTTP request reached the web proxy | `method`, `path` | `query`, `status_code`, `redirect_location`, `user_agent`, `src_ip` (proposal) |
| `web_post_body` | `web` | A POST body was captured | `path`, `body` (cut to 4 KiB) | |
| `credential_issued` | `web` | The registry created a generated credential | `username`, `source_ip` | |
| `session_started` | `ssh`, `web` | A proxied session begins after the gate passes | `src_ip`, `username`, `credential_kind` (`bait_fixed` or `generated`), `container_id` | |
| `session_ended` | `ssh`, `web` | A proxied session ends | `reason` (`idle_timeout`, `hard_cap`, `client_disconnect`, `proxy_error` or `brain_error`), `duration_s` | |
| `gate_decision` | `ssh`, `web` | The gate's verdict on both doors, after the rate limit, the root check, registry authentication and the container cap checks | `decision` (`allow` or `deny`), `reason`, `username`, `credential_kind`, `src_ip` | |
| `capacity_denied` | `ssh`, `web` | Login was valid but no container could be given (cap reached, `pool_empty` or `allocate_failed`) | `src_ip`, `username`, `reason`, `error_code` | |
| `ip_blocked` | `ssh`, `web` | The rate limit blocked an IP | `src_ip`, `failures_in_window`, `block_duration_s` | |

### Controller (owner of the producer: Toxkay)
All controller events have `door` = `internal` and `session_id` = `null`. The Edge creates sessions, the controller never does.

| `type` | When | Required keys | Optional keys |
|---|---|---|---|
| `container_allocated` | After `allocate` succeeds. Also sent again when an existing container is reused (`reused` is `true`), which is not a new container. | `container_id`, `reused` | |
| `container_destroyed` | After the container is deleted | `container_id`, `diff_saved` | |
| `container_error` | A destroy or an evidence save failed | `container_id`, `operation`, `message` (proposal) | |
| `container_resources` | Periodic resource snapshot (Phase 2). B chooses the interval. | `container_id`, `cpu_pct`, `mem_bytes`, `disk_bytes`, `processes` | |

### Not defined yet
`llm_call` and `honeytoken_used` are allowed types, but their payload keys will be written when the Brain and the honeytoken callback start producing them.

## Redis Streams
| Stream | Written by | Read by |
|---|---|---|
| events | proxies, registry, controller, capture | ingest, rules, dashboard |
| profiles | Brain | dashboard, injector |
| actions | Brain | injector |

Each message holds one field named `data`, containing the event as JSON.
