# Demo runbook (Karim and Fares)

The plan's Phase 3 exit rule: the full demo story runs **twice in a row**, and every
cage test prints "blocked". This is the script, what to show on the dashboard at each
step, and how to prove afterwards that it worked. Fares and Karim write it together and
rehearse it with everyone, so edit it freely.

The ports below are the defaults in `docker-compose.yml` and `edge/README.md`. Use the
ones of your setup.

## 1. Before the demo

Do these in order, about 10 minutes before.

| # | Do | Done when |
|---|---|---|
| 1 | Start from clean data: `docker compose down -v`, then `docker compose up -d --build redis ingest rules callback dashboard` | `docker compose ps` shows them running |
| 2 | Karen starts the decoy host and the controller. Sonosy starts the registry and both proxies | Each service answers its `/health` |
| 3 | Fares starts the Brain with the model he will use, and sets the fallback to the template | The Brain's health endpoint answers |
| 4 | Karen runs the cage tests | Every test prints `blocked` |
| 5 | Open the dashboard (http://127.0.0.1:8200) on the screen the audience sees. Open the Alerts page in a second tab | The overview is empty: 0 sessions, 0 alerts, 0 dead letters |
| 6 | Run `uv run python -m eval.e2e_check --latest 1` on a **rehearsal** run first | It prints `-> passed` |

**Never run `eval.redteam` on the demo stack.** It creates dead letters and test
sessions on purpose. Red-team a scratch stack, and keep the demo database clean.

## 2. The story

| Step | The attacker | The system | Show on the dashboard | About |
|---|---|---|---|---|
| A | `curl http://HOST:8080/.env` | The registry creates a credential for this visitor, registers it, then serves the file. | Nothing yet. Say that scans like this create no session. Overview: `dead letters` card is absent | 20 s |
| B | `ssh deploy@HOST -p 2222`, password from the file | The registry recognises the credential and links both visits to one identity. The gate allows it, a container is allocated, the session starts. | **A high alert appears**: "Generated credential used across doors (web to ssh)". A live session appears with case `live` | 30 s |
| C | `whoami`, `ls -la`, `cat ~/.bash_history` | Every command goes through the proxy. The rules label each one. | Open the session. **Timeline**: each command with its technique, goal and confidence | 60 s |
| D | (wait for the profile) | After 3 to 5 labelled events the Brain builds a profile. | The **Profile** card: goal, confidence, keywords | 20 s |
| E | `find / -name "*.pem"`, `ls /var/backups` | The Brain adds tailored files where the attacker has not looked yet, and plants a honeytoken. Nothing already seen changes. | New events in the timeline. Say the **freeze rule** out loud | 60 s |
| F | `cat ~/.aws/credentials` (the planted token) | The ledger sees the read, and the token is registered. | **A medium alert**: "Honeytoken file read". The row in the timeline is highlighted with its alert badge | 20 s |
| G | `exit` | Evidence is saved, the container is destroyed, the Brain writes the summary. | Case goes `ended`, then `closed`. The **SOC summary** card appears with headline, goal, severity, key events and the techniques the rules found | 30 s |
| H (optional) | From another machine: `curl http://HOST:8201/t/<token_id>` (the token id is in the alert detail) | The callback publishes `honeytoken_used`; ingest looks the token up. | **A high alert** for the same session: "Honeytoken used outside the decoy" | 20 s |

Total: about 5 minutes. Say what you are about to show before you show it.

## 3. After each run

```bash
uv run python -m eval.e2e_check --latest 1          # or --latest 2 after the second run
docker compose exec dashboard python -m eval.e2e_check --latest 2     # same, inside the container
```
It must print `-> passed` with 0 failed. The freeze-rule line says SKIP: the injector's
own tests cover it. Run the demo twice, then check `--latest 2`: both must pass.

Save the proof: `uv run python -m eval.e2e_check --latest 2 --json > eval/results/demo-check.json`.

## 4. When something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| No alert after step B | `credential_issued` or `gate_decision` events do not carry `identity_id` | Open the Alerts page. Check `docker compose logs ingest`. Tell Sonosy |
| Commands have no labels | The labeller is not running | `docker compose up -d rules`. Labels for old events appear because the labeller reads from the start |
| No profile after step C | The Brain is not reading `event_labelled`, or the LLM is down | Check the Brain's log. Its fallback builds a rule-only profile. Tell Fares |
| The summary says `template` | The LLM was down and the fallback worked | This is fine and part of the story. Say so |
| No summary at all | The Brain did not publish `soc_summary` | Fetch `/api/sessions/<id>/details` to confirm the facts are there. Tell Fares |
| The dashboard is empty but ingest is running | Wrong `SESSIONS_DB` or a stale volume | `docker compose down -v` and start again |
| `dead letters` card appears | A producer sent a bad message | `docker compose exec ingest python -c "import sqlite3;print(sqlite3.connect('/data/sessions.db').execute('select stream, error from dead_letters').fetchall())"`, then log it in `eval/BUG_LOG.md` |

## 5. Rehearsal log

Rehearse twice with everyone before the real demo. Fill one row each time.

| # | Date | Who drove | `e2e_check` result | Problems found (bug ids) | Signed off by |
|---|---|---|---|---|---|
| 1 | | | | | |
| 2 | | | | | |

## 6. Screenshots to take for the report

1. The overview with one live session and the high alert.
2. The session page: profile card, then the labelled timeline with an alert badge.
3. The SOC summary card, once with `llm` and once with `template` as the source.
4. The alerts page filtered to `high`.
5. The output of `eval.e2e_check --latest 2`.
6. The output of `observability.rules_report`.
7. The output of `eval.report_data` (the tables go into the report as they are).
