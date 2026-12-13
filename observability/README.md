# Observability (owner: Karim)

Reads every event from the Redis stream `events` and saves it in `sessions.db`.

## What is in sessions.db

| Table | Holds |
|---|---|
| `events` | Every valid event, exactly as sent (one row per `event_id`) |
| `dead_letters` | Messages that were not valid events, kept with the error |
| `seen_ledger` | What each attacker identity has been shown: pages (with status code and redirect) and files or folders listed or read over SSH |

Only ingest writes this file. Everyone else reads it.

## Run it

```bash
docker compose up -d redis ingest            # ingest saves to the sessions-data volume
uv run python -m observability.gen_events    # send the demo "attack" story
uv run python -m observability.gen_events --scenario scan
```

Without Docker for ingest: `uv run python -m observability.ingest`
(settings: `REDIS_URL`, `SESSIONS_DB`).

Look inside the database (ask the running container, do not copy the file: SQLite
keeps recent writes in `sessions.db-wal`, so a copy of `sessions.db` alone has no tables):

```bash
docker compose exec ingest python -c "
import sqlite3
c = sqlite3.connect('/data/sessions.db')
print(c.execute('select type, count(*) from events group by type').fetchall())
print('dead letters:', c.execute('select count(*) from dead_letters').fetchone())
for r in c.execute('select kind, path, status_code from seen_ledger'): print(r)
"
```

## Tests

`uv run pytest observability`. One test talks to a real Redis and is skipped when
none is reachable (start one with `docker compose up -d redis`).

## Known limits (Phase 1)

- An event without an `identity_id` is stored but never enters a ledger. A makes
  `identity_id` present on every event in Phase 2.
- The ledger records a path exactly as the attacker typed it. `abs_path` is filled
  only when it can be worked out (an absolute path, or a relative one with `cwd`).
  `~` paths and relative paths without `cwd` stay unresolved.
- Only these SSH commands add ledger rows: ls, dir, vdir, tree, du, find, cat, tac,
  nl, less, more, head, tail, strings, xxd, od, file, stat, bat, grep, egrep,
  fgrep, rg (also behind sudo, pipes and `;`). Other commands, `cd` tracking and
  command output are not covered yet.
