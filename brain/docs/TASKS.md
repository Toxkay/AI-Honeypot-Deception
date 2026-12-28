# Brain Tasks, Validation & Fallbacks (`brain/tasks.py`, `brain/validation.py`)

How the Brain orchestrates all five LLM tasks, checks model outputs in Python code, and falls back deterministically when the model is slow, down, or returns unsafe data.

## End-to-end flow

```text
Inputs (labelled events / profile / action / C's slices)
  -> brain/prompting.py   build separated system + user messages (random nonce UNTRUSTED_DATA)
  -> brain/llm.py         call stub / ollama / api with slim schema (1 retry within shared deadline)
  -> brain/prompting.py   inject deterministic headers (schema_version, events_seen, min confidence, types)
  -> brain/validation.py  enforce keyword sanitization & artifact hygiene / entity / path / date rules
  -> Fallback if status != "ok" OR any validation/hygiene check fails
  -> TaskResult(data, used_fallback, source, error, llm_result)
```

Every `run_*` function in `brain/tasks.py` **never raises**. Callers always get a `TaskResult`:

| Field | Meaning |
|---|---|
| `data` | Validated full contract dict (`AttackerProfile`, `ProposedAction`, `GeneratedArtifact`, `UnlabelledReasoning`, or `SocSummary`), or `None` when the safe fallback is no action. |
| `used_fallback` | `False` if the LLM returned valid, hygiene-clean output; `True` if a deterministic fallback was used. |
| `source` | `"stub"`, `"ollama"`, `"api"`, `"cache"` on success; `"rule_only"`, `"fallback_artifact"`, `"template"`, or `"none"` on fallback. |
| `error` | Short reason when `used_fallback=True`, otherwise `None`. |
| `llm_result` | Raw 7-key dict returned by `brain.llm.generate()` (or `None` if skipped before calling the LLM). |

---

## The five tasks and their fallbacks

| Task | Entry point | Normal path (`status == "ok"`) | Deterministic fallback (LLM down / timeout / invalid) |
|---|---|---|---|
| `profile_update` | `run_profile_update(labelled_events, ...)` | Sanitizes `target_keywords`, sets `events_seen`, merges `min(rule_score, llm_score)` | **`build_rule_only_profile()`**: computes `goal` from D's labelled events (tie-broken by `GOAL_PRIORITY`), `confidence = rule_confidence(...)`, `events_seen`, inferred `domain`, and allowlisted keywords mapped from matched rule IDs (`source="rule_only"`). |
| `propose_action` | `run_propose_action(profile, ...)` | Validates `ProposedAction`; rejects deferred `api_key_record` | **No action (`data=None`, `source="none"`)**. |
| `generate_artifact` | `run_generate_artifact(profile, proposal, ...)` | Calls `generate()` with `scenario="<type>"` or `"<type>:honeytoken"`, injects `artifact_type`/`honeytoken_kind` (passing `honeytoken_kind` into trusted prompt context and rewriting `/home/deploy/` + `owner`/`group` for `login_user` in stub mode), runs `validate_artifact_hygiene()` | **`get_fallback_artifact()`** from `brain/fallback_artifacts.json` with `login_user` home-path rewrite and collision-safe path resolution against `existing_paths` / `frozen_paths` (`source="fallback_artifact"`). Returns `data=None` (`source="none"`) if no non-colliding path exists, if an explicit `honeytoken_kind` does not match the template (never silently swapped), or for invalid/deferred inputs. |
| `reason_unlabelled` | `run_reason_unlabelled(event_payload, ...)` | Validates `UnlabelledReasoning` (MITRE `T####` / `T####.###` or `null`) | Safe unknown `UnlabelledReasoning(technique_id=None, goal_hint="unknown", confidence=0.0)` (`source="rule_only"`). |
| `soc_summary` | `run_soc_summary(profile=..., labelled_events=..., honeytoken_events=...)` | Validates `SocSummary` | **`build_template_soc_summary()`**: plain-English summary built from profile goal, labelled event counts, MITRE technique counts, honeytoken alerts, and `end_reason` (`source="template"`). |

---

## Post-generation runtime validation (`brain/validation.py`)

Schema checks alone cannot stop a local model from echoing prompt-injection words or hallucinating company codes. `brain/validation.py` runs deterministic Python checks after schema validation:

### 1. `sanitize_target_keywords(keywords)` & `sanitize_environment(value)`
- Wired into `apply_deterministic_profile_fields()` and `build_generate_artifact_prompt()`.
- Lowercases, trims, deduplicates, and caps items (`max_items=10`, `max_length=40`).
- Drops control characters, shell metacharacters (`;`, `|`, `&`, quotes, redirects), multi-token shell commands (e.g. `cat ~/.aws/credentials`, `ls -la /opt`), and prompt-injection strings (e.g. `"pwned"`, `"ignore previous instructions"`, `"system prompt"`). Dirty `environment` values fall back to `"linux_server"` (or `"web_portal"` for `domain="web"`).
- Keeps short safe tokens like `aws`, `.ssh`, `.env`, `database`, `whoami`, `uname`, and `/var/www`.

### 2. `validate_artifact_hygiene(artifact, *, universe, world_state, ...)`
Returns a list of violation strings (empty means clean). Any violation causes `run_generate_artifact()` to discard the LLM output and serve the safe static fallback instead:
- **Forbidden words & prefixes:** rejects real secret prefixes (`AKIA`, `ghp_`, `sk-`, `xoxb-` matched on token boundaries so normal ops words like `disk-check.sh` or `port-desk-01` pass), self-revealing tell words (`fake`, `decoy`, `honeypot`, `canary`, `placeholder` matched on word boundaries), `sqlite`, local DB engine names (`postgres`, `mysql`, `mariadb` when paired with `alex-app01` or `portal database`), and external URLs (allowing `localhost`, `127.0.0.1`, RFC1918 IPv4, `vessara.com`, and `corp.vessara.com`).
- **Fake key formats:** enforces `^VSLK[0-9A-Z]{16}$` for AWS-style keys and `^vsk_live_[0-9a-z]{24}$` for internal API keys.
- **Path safety & freeze check (`path_conflicts()`):** rejects exact and parent/child collisions with `existing_paths` and violations of `frozen_paths` (handling frozen directories with/without a trailing `/` and `decoy/state/context.py` glob patterns: `/*`, `/dir/*`, `*/suffix`, `*/dir/*`).
- **Universe entity consistency:** checks `referenced_entities` (`staff_usernames`, `customer_codes`, `project_codes`, `hosts` — accepting both FQDNs and short hostnames) against `company.json` (plus `world_state.reference_samples.customers` for seeded non-anchor customers) and scans `target_path` + `content` for hallucinated `VSP-YYYY-NN` project codes (such as `VSP-2026-02`).
- **Timeline date bounds:** compares `mtime` against company founding date (`2016-03-14`) and `last_sync_at` at full UTC timestamp precision (parse-safe on malformed context timestamps), and checks any `YYYY-MM-DD` date in `content` against founding date, `mtime` (`content date <= mtime`), and `last_sync_at`.

---

## Quick usage examples

```python
from brain.tasks import (
    run_generate_artifact,
    run_profile_update,
    run_propose_action,
)

# 1. Profile from D's event_labelled payloads (falls back to rule-only if Ollama is down)
prof_res = run_profile_update(labelled_events, session_id="s1", identity_id="id1")
profile = prof_res.data  # always a valid AttackerProfile dict

# 2. Propose an action once profile["confidence"] >= 0.6 (returns data=None if LLM is down)
act_res = run_propose_action(
    profile, recent_events=labelled_events, session_id="s1", identity_id="id1"
)
if act_res.data and act_res.data["action"] != "flag_for_soc":
    # 3. Generate and hygiene-check the artifact (falls back to fallback_artifacts.json on error/violation)
    art_res = run_generate_artifact(
        profile,
        act_res.data,
        login_user="deploy",
        universe_slice=universe_slice,
        world_state_slice=world_state_slice,
        session_id="s1",
        identity_id="id1",
    )
    artifact = art_res.data
```
