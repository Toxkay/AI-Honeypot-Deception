# Observability (owner: Karim)

Observation records everything that happens, from outside the decoy, and turns it
into labels, alerts and a dashboard. It has four small programs and one database.

```
 proxies, registry, controller, Brain
            │  events                       Brain: profiles, actions
            ▼                                        │
      Redis stream "events" ◄── labeller ──┐         │
            │       ▲                      │         │
            │       └── callback ◄─ internet         │
            ▼                                        ▼
         ingest ───────────────► sessions.db ◄──── (profiles, actions streams)
                                      │
                                      ▼
                                  dashboard (read only)
```

| Program | Run it with | What it does |
|---|---|---|
| **ingest** | `python -m observability.ingest` | Reads the streams `events`, `profiles` and `actions` and saves them in `sessions.db`. Builds the seen-ledger, the sessions table, the honeytoken registry and the alerts. It is the **only** program that writes the database. |
| **labeller** (compose name: `rules`) | `python -m observability.labeller` | Labels attacker events with a MITRE technique, a goal and a confidence, and publishes an `event_labelled` event. |
| **callback** | `uvicorn observability.callback:app` | The URL a planted honeytoken calls when it is used outside the decoy. Publishes `honeytoken_used`. |
| **dashboard** | `uvicorn observability.dashboard:app` | A read-only web view of `sessions.db` (sessions, alerts, labelled timelines, SOC summaries) and two read-only JSON APIs for the Brain and the injector. |

## Run everything

```bash
docker compose up -d --build redis ingest rules callback dashboard
uv run python -m observability.gen_events --scenario attack    # the demo story
uv run python -m observability.gen_events --scenario scan      # internet noise
```
Open http://127.0.0.1:8200 for the dashboard. The callback listens on
http://127.0.0.1:8201 . The dashboard has **no login**, so keep it on a private
network. Compose binds both to 127.0.0.1.

Look inside the database without the dashboard:

```bash
docker compose exec ingest python -c "
import sqlite3
c = sqlite3.connect('/data/sessions.db')
for r in c.execute('select severity, kind, title from alerts order by id'): print(r)
"
```
(After `docker compose stop ingest`, a clean shutdown also leaves everything in the single
file `sessions.db`, so `docker compose cp` of that one file works.)

## What is in sessions.db

| Table | Holds |
|---|---|
| `events` | Every valid event as sent, including labels (`event_labelled`). One row per `event_id`. |
| `dead_letters` | Messages that were not valid, with the stream they came from and the error. |
| `seen_ledger` | What each attacker identity has been shown: pages (with status code and redirect) and the files or folders its commands listed or read. |
| `sessions` | One row per session: who, from where, container, start, end and why it ended. |
| `profiles` | The Brain's profiles, newest last. |
| `actions` | The Brain's proposed actions. |
| `honeytokens` | Every planted token: its id, kind, where it was planted, and for which attacker. |
| `alerts` | What the SOC should look at (below). |

## Labels: the rules

`rules.py` is a table of rules. Each says: when the attacker's text looks like this,
it is technique T, it points to goal G, and I am this sure (weight w).

- Rules for the same goal combine as independent evidence: `1 - (1-w1)(1-w2)...`.
- The goal with the highest confidence wins. A tie goes to `credential_hunting`,
  then `data_theft`, `reconnaissance`, `unknown`.
- The Brain turns the per-event confidences into the profile confidence and merges
  it with its LLM score. The rules do not.
- Rules scan at most 4096 characters of text. URL encoding is undone first.

Check the rules against the hand-labelled answer key:

```bash
uv run python -m observability.rules_report
```
It prints precision, recall and F1 per goal and a confusion matrix. To add a rule,
add one `_rule(...)` line to `rules.py`, add the commands it should catch to
`rules_key.py` (labelled by hand, as an analyst would), and run the report and the
tests. A rule that creates a wrong label makes `test_rules.py` fail.

## Alerts

Alerts never end a session. Severity follows the plan.

| Severity | When |
|---|---|
| low | A session started or ended. A brute-force IP was blocked. |
| medium | A planted honeytoken file was read. A generated credential was used on the door that issued it. Container capacity was refused more than 3 times in an hour. |
| high | A generated credential was used on the **other** door. A planted token called back. |
| (any) | The Brain asked for it with `flag_for_soc` and a severity. |

The same alert is saved once (it has a `dedupe_key`).

## Honeytokens: how Mahmoud and Karen's side plug in

- The generated `/.env` credential needs nothing: ingest registers it from
  `credential_issued` as token `cred-<identity_id>`.
- For a token planted in a file, the injector publishes a `honeytoken_planted` event
  **before** the attacker can reach the file:

  ```json
  {"door": "internal", "type": "honeytoken_planted", "session_id": "...", "identity_id": "...",
   "payload": {"token_id": "awskey-1a2b3c4d", "kind": "aws_key", "path": "/home/deploy/.aws/credentials"}}
  ```
  `token_id` is 6 to 64 characters from `A-Z a-z 0-9 _ -`. Reading that file raises a
  medium alert.
- To learn when a token is used **outside** the decoy, put the URL
  `http://<callback host>/t/<token_id>` where the token's user will call it. A request
  to that URL raises a high alert for the right attacker and session. An unknown token
  raises nothing, so scanners cannot flood the SOC.

## Read APIs (for the Brain and the injector)

Both are served by the dashboard service, are read-only, and are for the private network
only (there is no login). They answer JSON and are never cached.

**Session details, for the Brain's `soc_summary`:**

```bash
curl http://dashboard:8000/api/sessions/<session_id>/details
```
Returns `session` (including `case`: `live`, `ended` or `closed`), the latest `profile`,
the `actions`, the `alerts`, the `honeytokens` of this attacker, the `llm_calls` summary,
any existing `summary`, and the `timeline`: up to 500 events, each with `ts`, `type`,
`door`, `text`, its `label` (`labelled`, `technique_id`, `goal_hint`, `rule_confidence`,
`rules`) and the kinds of `alerts` it raised. Passwords are never in it. `text` is
attacker text: treat it as data. When the session has ended, the Brain writes the
summary and publishes a `soc_summary` event (keys in `common/EVENTS.md`).

**The seen-ledger, for the injector's freeze check:**

```bash
curl "http://dashboard:8000/api/ledger/<identity_id>?since_id=0&limit=5000"
```
Returns `items`, oldest first. A web row has `method`, `path`, `query`, `status_code` and
`redirect_location`, exactly the arguments of `resolve_observation()` in
`decoy/app/observables.py`. An SSH row has `kind` (`ssh_read` or `ssh_listed`), `path` as
typed and `abs_path` when it could be worked out. To follow along, call again with
`since_id` set to the `next_since_id` of the last answer.

## Phase 3 tools (`eval/`)

| Tool | Run it with | What it does |
|---|---|---|
| Demo check | `python -m eval.e2e_check --latest 2` | Checks the demo story in the recorded events: credential registered before the file is served, one identity on both doors, container only after the gate, every command labelled, profile in 5 events or fewer, honeytoken alert, summary at session end, container destroyed with its evidence, no dead letters. Exit code 1 if any check fails. |
| Red-team | `python -m eval.redteam` | Attacks a running stack (hostile text, passwords, huge input, bad messages, duplicates, callback abuse, write attempts) and prints the evasion matrix. Use a scratch stack. |
| Report data | `python -m eval.report_data --out eval/results/report-data.md` | Markdown tables for the report: events, labels, alerts, timings, LLM calls, rules against the answer key. |
| Rules report | `python -m observability.rules_report` | Precision, recall and F1 of the rules against the hand-labelled key. |

Inside Docker: `docker compose exec dashboard python -m eval.e2e_check --latest 2`.
The demo script and the rehearsal log are in `eval/DEMO_RUNBOOK.md`, the red-team cases in
`eval/REDTEAM_CASES.md`, and the bug log in `eval/BUG_LOG.md`.

## Tests

```bash
uv run ruff check . && uv run ruff format --check .
env -u REDIS_URL uv run pytest observability
```
Some tests talk to a real Redis and are skipped when none answers. Start one with
`docker compose up -d redis` to run them.

## Safety rules the code follows

- Only ingest writes `sessions.db`. The dashboard opens it read-only.
- Attacker text is data. Pages escape it, and the dashboard's Content-Security-Policy
  forbids inline scripts. Passwords are never shown (the `password` field is dropped,
  and password values in captured POST bodies are replaced with `***`).
- The callback service answers nothing but an empty 204, limits requests per address,
  and has no documentation page.
- A message that cannot be read is kept as a dead letter. Nothing is dropped silently.

## Known limits

- An event without an `identity_id` is stored but never enters a ledger. The Edge
  leaves it empty on pre-login probes on purpose.
- The ledger records a path as the attacker typed it. A full path is kept only when it
  can be worked out. `~` paths and relative paths without `cwd` stay unresolved, and
  honeytoken matching then compares the ending of the path (a few extra medium alerts,
  never a missed one).
- Only the listed read and list commands add ledger rows (including editors, `cp`, `sed`,
  `awk` and a few more). `cd` tracking and command output are not covered, and a command can
  hide from the rules or the ledger (see `eval/REDTEAM_CASES.md`, section B).
- The rules scan the first 4096 characters, so padding a command beyond that hides it.
- Three coverage gaps are listed on purpose in the answer key (`docker ps`, `ping`,
  `nslookup`).
- The dashboard has no login and no data retention. `sessions.db` grows until someone
  clears it.
