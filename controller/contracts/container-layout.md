# Decoy container layout (DRAFT v0.1)

Owner: B (Karen)
Needed by: C (Flask app, injector, Universe), D (seen-ledger web paths), A (bait users)
Status: draft. Everything marked **PROPOSAL** is a suggestion to confirm, not a decision.

## What this is

A description of what is inside every decoy container, so that C knows where to
put files and A and D know which accounts and paths exist. 

Every decoy is a clone of one golden image, so this layout is the same for every attacker.

## 1. Base image

| Item | Value |
| --- | --- |
| Runtime | Incus system container (real init system) |
| OS | Ubuntu 24.04 LTS  |
| Services inside | `sshd` and the Flask decoy app, running together |
| Network | One interface on the isolated bridge, no route out, no internet |
| Limits | A CPU, B GiB RAM, X processes, Y GiB disk |

Nothing else runs inside the container. No agents. Logging and capture happen
outside it.

## 2. User accounts

| Account | Purpose | Home | Shell | sudo | Status |
| --- | --- | --- | --- | --- | --- |
| `deploy` | The bait user. Its credential is the one written into the generated `.env`. | `/home/deploy` | `/bin/bash` | ? | name comes from the proposal's demo story |
| `admin` | Second bait user | `/home/admin` | `/bin/bash` | yes  | A to confirm |
| `backup` | Third bait user | `/home/backup` | `/bin/bash` | no **PROPOSAL** | A to confirm |
| `root` | Exists as on any server. **Never accepted for login** (gate rule). | `/root` | `/bin/bash` | n/a | fixed |

Notes:

- A owns the final names and passwords. The names above, apart from `deploy`, are suggestions
- The user's password is set at `allocation` so `sudo` and `su` behave normally
(Phase 2). Who supplies the password is still open (contract question Q1).

## 3. Where the app lives

| Thing | Path | Notes |
| --- | --- | --- |
| Flask app | `/opt/portal` | **PROPOSAL**, C owns the app |
| SQLite database | `/opt/portal/data/portal.db` | **PROPOSAL** |
| `.env` file | `/opt/portal/.env` | Exposed through the front proxy as `/.env` (deliberate flaw 1) |
| App owner | `www-data` or a dedicated `portal` user | **PROPOSAL**, C to decide |

The app opens the database with a **read-only account** (per the proposal), and
must not contain any flaw that allows code execution or outbound access.

C: if the app needs a different layout (static files, templates, virtualenv),
change this table. It should stay the single source for paths.

## 4. Where injection may write

Contract question Q3. `inject` rejects any path outside these roots.

| Root | Used for | Owner of injected files |
| --- | --- | --- |
| `/home/<user>/` | files in a user's home (keys, notes, history) | that user |
| `/opt/` | backups, scripts, config next to the app | caller sets it |
| `/var/www/` | web content | `www-data` **PROPOSAL** |
| `/srv/` | data folders | caller sets it |
| `/tmp/` | temporary files | caller sets it |

Rules:

- The caller (C's injector) sets `owner`, `group` and `mode` on each request.
The backend applies them as given.
- Injection only adds. It never overwrites or deletes. Missing parent folders
are created, owned like the nearest existing parent (to be confirmed in the
spike).
- C's freeze rule against the seen-ledger is still the main check. The backend
refusing to overwrite is a second, independent check.

## 5. What exists before the Brain adds anything

A fresh container must not look empty. These must exist in the golden image, so
the Brain only adds to them:

| Path | Content | Who fills it |
| --- | --- | --- |
| `/home/<user>/` | ordinary dotfiles, a small `.bash_history` | C **PROPOSAL** |
| `/opt/backups/` | folder exists, may be empty | B creates, C fills |
| `/var/log/` | normal system logs | comes with the OS |
| `/opt/portal/` | the app, `.env`, database | C |

The database is seeded by C (about 150 customers, 600 orders and 600 invoices
per the Phase 1 plan). The Universe file is the single source for names.

## 6. Web paths (for D's seen-ledger)

The seen-ledger records pages served per attacker, so D needs the list of web
paths the decoy exposes. C owns the list.

Known from the proposal: `/robots.txt`, `/.env`, `/login`, and a customer
search at `/customers?q=`. The Phase 1 plan says the app has X pages, so
**C: please send the full list.**

## 7. Timezone

| Option | Pro |
| --- | --- |
| UTC  | normal for servers, no daylight-saving changes |

Timestamps on injected files must match it, because an attacker can compare `date` with `ls -l`. 

## 8. Not decided here

- `ctime` (change time) cannot be backdated from outside. What `stat` shows is
being tested in the Phase 0 spike and will be documented there.
- SSH host keys inside each container, and how they relate to the fixed host
key the proxies present. To discuss with A.

## Questions to confirm

| # | Question | Ask | Proposed answer |
| --- | --- | --- | --- |
| L1 | Ubuntu 24.04 as the base image? | C | yes |
| L2 | Final bait user names, sudo for each | A | `deploy`, `admin`, `backup`; sudo for first two |
| L3 | App paths under `/opt/portal` and which user owns them | C | as in section 3 |
| L4 | Allowed injection roots | C | as in section 4 |
| L5 | What must exist in the base image (section 5) | C | as in section 5 |
| L6 | Full list of web paths | C | C supplies it |

## Change log

| Version | Date | Change |
| --- | --- | --- |
| 0.1 | 2026-11-29 | First draft | 