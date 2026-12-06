Owner: B (Karen). Needed by: C (portal app, injector, Universe), D (seen-ledger web paths), A (login accounts).
Status: v0.2 plus A's answers from the `edge/skeleton` branch. **A and C disagree on the login accounts (section 2). They must settle it.** Items marked **PROPOSAL** are still suggestions. **OPEN** needs a named person.

## What this is

A description of what is inside every decoy container, so C knows where to put files and A and D know which accounts and paths exist. Every decoy is a clone of one golden image, so this layout is the same for every attacker.

The fiction (from `decoy/universe`): the container is **`alex-app01.corp.vessara.com`**, the Operations Portal host of **Vessara Logistics S.A.E.**, which also gives SSH to operations staff. Everything below must agree with `decoy/universe/company.json`, which is the source of truth for names. If this file and `company.json` disagree, `company.json` wins and this file is fixed.

## 1. Base image

| Item | Value |
| --- | --- |
| Runtime | Incus system container (real init system) |
| OS | **Debian 12** *(changed from Ubuntu 24.04: `company.json` says `alex-app01` runs Debian 12, and an attacker can read `/etc/os-release`)* |
| Hostname | `alex-app01`, FQDN `alex-app01.corp.vessara.com` |
| Services inside | `sshd` and the portal app, running together |
| Network | One interface on the isolated bridge, no route out, no internet, no DNS |
| Limits | 2 CPU, 1 GiB RAM, 512 processes, 5 GiB disk (as in the Backend contract) |

Nothing else runs inside the container. No agents. Logging and capture happen outside it.

**CODE:** the Docker stand-in image default (`DECOY_IMAGE`) is still `ubuntu:24.04`; change it to `debian:12` so development matches.

## 2. User accounts

**A and C currently disagree, and this is the main open point of this file.**

- **A's gate** (`edge/gate.yaml`, `edge/CONTRACTS.md`) lets attackers log in over SSH as `deploy`, `admin` and `backup`. So these three must be real OS accounts in the container, and the proxy's public key goes into each one's `authorized_keys`.
- **C's Universe** (`company.json`) says `admin` is a *portal-only* login with no shell, `backup` does not exist, and `deploy` has no sudo (`privileged: false`).

**What B builds, following A** (the gate is the behaviour an attacker actually meets). C updates `company.json` to match, or A removes the logins. Both cannot stay as they are.

| Account | Who can log in | Sudo | Password | Source |
| --- | --- | --- | --- | --- |
| `deploy` | SSH, and the per-visitor credential issued at `/.env` | yes | Phase 1: fixed bait `deploy2024`. Phase 2: per-visitor, set at allocation from `credentials` | A |
| `admin` | SSH and web (fixed bait pair) | yes | fixed bait password, in `gate.yaml` | A |
| `backup` | SSH (fixed bait pair) | no | fixed bait password, in `gate.yaml` | A |
| `root` | **never** (gate rule) | n/a | locked | fixed |
| `mfahmy`, `yadel`, `hsherif`, `knabil`, `alotfy` | **nobody**, the gate does not accept them | none (**PROPOSAL**) | locked (`!`) | Universe staff with `shell_access: true` |

Notes:

- The five staff accounts exist for realism only: they appear in `/etc/passwd`, have home folders and `.bash_history`, and show up in `last` and in the portal's audit data. Nobody can log in with them.
- The fixed bait passwords live in A's `gate.yaml`, which is the single source. B bakes them into the golden image from that file; they are not written into this document.
- **OPEN (C):** add `backup` to `company.json`, set `admin` to `shell_access: true`, and change the `privileged` flag of `deploy` and `admin` (or tell A to change the gate). Until then, B builds A's version.
- **OPEN (A):** is `admin` also a *portal* login (web door)? `gate.yaml` says yes (`doors: [ssh, web]`). That fits C: the same name exists as an OS account and as a row in the portal's `users` table.

## 3. Where the app lives

The Universe describes a **read-only reporting mirror** of the ERP on `alex-db01`. It renders synced data and writes nothing locally. That is why the database is read-only, sessions are signed cookies, and the audit log is seeded content.

| Thing | Path | Notes |
| --- | --- | --- |
| Portal app | `/opt/portal` | **PROPOSAL**, C owns the app |
| Portal database | `/opt/portal/data/portal.db` | **PROPOSAL.** Say "the portal database" everywhere. **Never name the engine** in a file name, config or note (Universe rule 8), so the engine can change. A neutral `.db` name is fine; `.sqlite` is not. |
| Sync-status file | `/opt/portal/data/sync_status.json` | **OPEN Q8.** The dashboard reads its "last sync" time from a static file. C names path and format. |
| App owner | a dedicated `portal` user (no login shell) | **PROPOSAL**, C to decide |
| Health check | `GET /healthz` returns plain `ok` | In C's routes. The controller uses it to decide that a container is ready. |

The app opens the database with a **read-only account** and must not contain any flaw that allows code execution or outbound access.

**`.env` is not a file on the web side.** v0.1 listed `/opt/portal/.env`. C's routes file says the opposite: `/.env` is an **Edge-owned URL**, never forwarded to the app, and "the app's web root contains no `.env`". The `.env` the attacker downloads is generated by A's Edge. Whether the container also holds a separate `.env`-style config file on disk is up to C (**OPEN**). If it does, it is bait content, injected like any other file.

## 4. Web paths (for D's seen-ledger)

C's `decoy/app/routes.md` lists them. Nine pages plus a few endpoints:

| Path | Auth | Notes |
| --- | --- | --- |
| `GET /login` | no | Edge serves it **before** allocation, the app **after**; the two responses must be byte-identical |
| `GET /` | yes | Dashboard; reads no database |
| `GET /customers?q=&page=` | yes | The injectable route; page size 25 |
| `GET /customers/<code>` | yes |  |
| `GET /orders?status=&page=` | yes |  |
| `GET /orders/<ref>` | yes |  |
| `GET /invoices?status=&page=` | yes |  |
| `GET /invoices/<invoice_no>` | yes |  |
| `GET /admin` | yes + admin | Gated by the weak `admin` login |
| `POST /login`, `GET /logout`, `GET /static/<path>`, `GET /healthz`, any unmatched path (404 page) | n/a |  |
| `/.env`, `/robots.txt` | Edge only | Never reach the container |

**L6 answered.** D can build the seen-ledger from this list. The freeze unit of each page is in C's routes file.

## 5. What exists before the Brain adds anything

A fresh container must not look empty. These must exist in the golden image, so the Brain only adds to them.

| Path | Content | Who fills it |
| --- | --- | --- |
| `/home/<user>/` for each account in section 2 | ordinary dotfiles, a small `.bash_history` | C **PROPOSAL** |
| `/opt/backups/` | folder exists, may be empty | B creates, C fills |
| `/var/log/` | normal system logs | comes with the OS |
| `/opt/portal/` | the app and its database | C |

The portal database is seeded at build time by C (about 150 customers, 600 orders, 600 invoices; the 12 anchor customers come from `company.json`). Build time is constructive only; the LLM is never called there.

## 6. Timezone

**UTC.** Reasons: normal for servers, no daylight-saving changes, and the rest of the system already uses it (D's events, C's `schema.sql` timestamps as ISO-8601 UTC).

Timestamps on injected files must be consistent with it, because an attacker can compare `date` with `ls -l`. Dates must fall between 2016-03-14 (company founded) and the deployment date, and never precede the event they describe (Universe rule 3). Injected transactional database rows are dated at or before the last sync (C's routes file).

## 7. Where injection may write

`inject` rejects any path outside these roots (Backend contract section 3.2).

| Root | Used for | Owner of injected files |
| --- | --- | --- |
| `/home/<user>/` | keys, notes, history | that user |
| `/opt/` | backups, scripts, config next to the app | caller sets it |
| `/var/www/` | web content | caller sets it (`www-data` **PROPOSAL**) |
| `/srv/` | data folders | caller sets it |
| `/tmp/` | temporary files | caller sets it |

Rules (all enforced by the backend, from the Phase 0 spike):

- The caller (C's injector) sends `owner`, `group` and `mode` on every request; the backend applies them as given.
- **Injection only adds.** An existing path gives `path_exists`. The freeze rule against the seen-ledger is the main check; the backend's check is the second, independent one.
- Missing parent folders are created with the **file's uid/gid and mode `0750`**.
- `mtime` can be set; **`ctime` and birth time cannot be backdated.**
- Paths must be absolute and normalized, with no `..`. A path that reaches a root **through a symlink is refused**, because the decoy filesystem is attacker-controlled. Setuid/setgid modes are refused. Maximum 5 MiB per file.

## 8. Not decided here

- **SSH host keys: answered by A.** The Edge proxy presents **one fixed, persistent host key** to attackers. Containers keep their own internal host key, and the proxy skips `known_hosts` checks on the isolated bridge, so an attacker never sees a mismatch. Low priority for B: regenerate host keys per clone only if it is cheap.
- Realistic `last`/`lastlog`/`auth.log` content for the five accounts (a fresh container shows no logins). Owner: C; B only provides the injection path.

## Questions and status

| # | Question | Ask | Status |
| --- | --- | --- | --- |
| L1 | Base image | C | **ANSWERED by the Universe: Debian 12** (not Ubuntu 24.04). C to tick. |
| L2 | Final accounts and sudo | A, C | **A answered:** `deploy` (sudo), `admin` (sudo), `backup` (no sudo), `root` never. **CONFLICT with C's Universe** (see section 2). B follows A until C and A agree. |
| L3 | App paths and owner | C | **OPEN**, proposal in section 3 |
| L4 | Injection roots | C | Proposal in section 7, in the code since Phase 0. C to tick. |
| L5 | What exists in the base image | C | **OPEN**, proposal in section 5 |
| L6 | Full list of web paths | C | **ANSWERED** (section 4) |
| L7 | Timezone | B, C | **ANSWERED: UTC** |
| L8 | Is there a `.env`-style file on the container disk? | C | **OPEN** (section 3) |
| L9 | Sync-status file path, format and who refreshes it (Backend Q8) | C | **OPEN** |

## Change log

| Version | Date | Change |
| --- | --- | --- |
| 0.1 | 2026-11-29 | First draft |
| 0.3 | 2026-12-06 | A's answers from `edge/skeleton`: login accounts are `deploy`, `admin`, `backup` (conflict with the Universe flagged); staff accounts become non-login realism accounts; SSH host keys answered |
| 0.2 | 2026-12-06 | Debian 12; hostname and company from the Universe; accounts rebuilt from `company.json` (no `admin` or `backup` OS users, five staff added); `.env` is Edge-owned; database naming rule; web paths from C's routes (L6); UTC (L7); spike rules for injection; open points L8, L9 |

Owner: B (Karen). Needed by: C (portal app, injector, Universe), D (seen-ledger web paths), A (login accounts).
Status: v0.1 updated with what C's files in `decoy/` (Universe, routes, schema) and D's event contract already decide. Items marked **PROPOSAL** are still suggestions. **OPEN** needs a named person.

## What this is

A description of what is inside every decoy container, so C knows where to put files and A and D know which accounts and paths exist. Every decoy is a clone of one golden image, so this layout is the same for every attacker.

The fiction (from `decoy/universe`): the container is **`alex-app01.corp.vessara.com`**, the Operations Portal host of **Vessara Logistics S.A.E.**, which also gives SSH to operations staff. Everything below must agree with `decoy/universe/company.json`, which is the source of truth for names. If this file and `company.json` disagree, `company.json` wins and this file is fixed.

## 1. Base image

| Item | Value |
| --- | --- |
| Runtime | Incus system container (real init system) |
| OS | **Debian 12** *(changed from Ubuntu 24.04: `company.json` says `alex-app01` runs Debian 12, and an attacker can read `/etc/os-release`)* |
| Hostname | `alex-app01`, FQDN `alex-app01.corp.vessara.com` |
| Services inside | `sshd` and the portal app, running together |
| Network | One interface on the isolated bridge, no route out, no internet, no DNS |
| Limits | 2 CPU, 1 GiB RAM, 512 processes, 5 GiB disk (as in the Backend contract) |

Nothing else runs inside the container. No agents. Logging and capture happen outside it.

**CODE:** the Docker stand-in image default (`DECOY_IMAGE`) is still `ubuntu:24.04`; change it to `debian:12` so development matches.

## 2. User accounts

From `company.json` (`service_accounts`, `staff`). Only people with `shell_access: true` have a login on this host.

| Account | Kind | Home | Shell | sudo | Source |
| --- | --- | --- | --- | --- | --- |
| `deploy` | Bait user. Its per-visitor credential is the one issued at `/.env`. Created 2021-11-15, used for portal deployment and the nightly backup upload. | `/home/deploy` | `/bin/bash` | **no** (`privileged: false`) | Universe |
| `mfahmy` (Systems Administrator) | Staff | `/home/mfahmy` | `/bin/bash` | **PROPOSAL** yes (IT) | Universe |
| `yadel` (DevOps Engineer) | Staff | `/home/yadel` | `/bin/bash` | **PROPOSAL** yes (IT) | Universe |
| `hsherif` (Operations Manager) | Staff | `/home/hsherif` | `/bin/bash` | no | Universe |
| `knabil` (Operations Coordinator) | Staff | `/home/knabil` | `/bin/bash` | no | Universe |
| `alotfy` (Warehouse Supervisor) | Staff | `/home/alotfy` | `/bin/bash` | no | Universe |
| `root` | Exists as on any server. **Never accepted for login** (gate rule). | `/root` | `/bin/bash` | n/a | fixed |

Changes from v0.1:

- **`admin` is not an OS account.** In the Universe it is the shared *portal* login (`kind: portal`, `shell_access: false`). It exists only as a row in the portal's `users` table, with a password owned by A's registry.
- **`backup` is removed.** The Universe has no such account; the nightly backup upload is done by `deploy`.
- The staff list is exactly the five `shell_access: true` people. Staff without shell access (finance, sales, support, the director) have no account here.

Open points:

- **OPEN (A, C):** which accounts besides `deploy` can be logged into with the generated credentials, and do `mfahmy` and `yadel` get `sudo`? The gate decides who can log in; this file only says who exists.
- **OPEN Q1 (A):** the `deploy` password is per visitor, issued by the registry (D's `credential_issued` event) and set inside the container at allocation, so `sudo`/`su` behave normally. Who passes the password to `allocate` is still being decided (see the Backend contract).

## 3. Where the app lives

The Universe describes a **read-only reporting mirror** of the ERP on `alex-db01`. It renders synced data and writes nothing locally. That is why the database is read-only, sessions are signed cookies, and the audit log is seeded content.

| Thing | Path | Notes |
| --- | --- | --- |
| Portal app | `/opt/portal` | **PROPOSAL**, C owns the app |
| Portal database | `/opt/portal/data/portal.db` | **PROPOSAL.** Say "the portal database" everywhere. **Never name the engine** in a file name, config or note (Universe rule 8), so the engine can change. A neutral `.db` name is fine; `.sqlite` is not. |
| Sync-status file | `/opt/portal/data/sync_status.json` | **OPEN Q8.** The dashboard reads its "last sync" time from a static file. C names path and format. |
| App owner | a dedicated `portal` user (no login shell) | **PROPOSAL**, C to decide |
| Health check | `GET /healthz` returns plain `ok` | In C's routes. The controller uses it to decide that a container is ready. |

The app opens the database with a **read-only account** and must not contain any flaw that allows code execution or outbound access.

**`.env` is not a file on the web side.** v0.1 listed `/opt/portal/.env`. C's routes file says the opposite: `/.env` is an **Edge-owned URL**, never forwarded to the app, and "the app's web root contains no `.env`". The `.env` the attacker downloads is generated by A's Edge. Whether the container also holds a separate `.env`-style config file on disk is up to C (**OPEN**). If it does, it is bait content, injected like any other file.

## 4. Web paths (for D's seen-ledger)

C's `decoy/app/routes.md` lists them. Nine pages plus a few endpoints:

| Path | Auth | Notes |
| --- | --- | --- |
| `GET /login` | no | Edge serves it **before** allocation, the app **after**; the two responses must be byte-identical |
| `GET /` | yes | Dashboard; reads no database |
| `GET /customers?q=&page=` | yes | The injectable route; page size 25 |
| `GET /customers/<code>` | yes |  |
| `GET /orders?status=&page=` | yes |  |
| `GET /orders/<ref>` | yes |  |
| `GET /invoices?status=&page=` | yes |  |
| `GET /invoices/<invoice_no>` | yes |  |
| `GET /admin` | yes + admin | Gated by the weak `admin` login |
| `POST /login`, `GET /logout`, `GET /static/<path>`, `GET /healthz`, any unmatched path (404 page) | n/a |  |
| `/.env`, `/robots.txt` | Edge only | Never reach the container |

**L6 answered.** D can build the seen-ledger from this list. The freeze unit of each page is in C's routes file.

## 5. What exists before the Brain adds anything

A fresh container must not look empty. These must exist in the golden image, so the Brain only adds to them.

| Path | Content | Who fills it |
| --- | --- | --- |
| `/home/<user>/` for each account in section 2 | ordinary dotfiles, a small `.bash_history` | C **PROPOSAL** |
| `/opt/backups/` | folder exists, may be empty | B creates, C fills |
| `/var/log/` | normal system logs | comes with the OS |
| `/opt/portal/` | the app and its database | C |

The portal database is seeded at build time by C (about 150 customers, 600 orders, 600 invoices; the 12 anchor customers come from `company.json`). Build time is constructive only; the LLM is never called there.

## 6. Timezone

**UTC.** Reasons: normal for servers, no daylight-saving changes, and the rest of the system already uses it (D's events, C's `schema.sql` timestamps as ISO-8601 UTC).

Timestamps on injected files must be consistent with it, because an attacker can compare `date` with `ls -l`. Dates must fall between 2016-03-14 (company founded) and the deployment date, and never precede the event they describe (Universe rule 3). Injected transactional database rows are dated at or before the last sync (C's routes file).

## 7. Where injection may write

`inject` rejects any path outside these roots (Backend contract section 3.2).

| Root | Used for | Owner of injected files |
| --- | --- | --- |
| `/home/<user>/` | keys, notes, history | that user |
| `/opt/` | backups, scripts, config next to the app | caller sets it |
| `/var/www/` | web content | caller sets it (`www-data` **PROPOSAL**) |
| `/srv/` | data folders | caller sets it |
| `/tmp/` | temporary files | caller sets it |

Rules (all enforced by the backend, from the Phase 0 spike):

- The caller (C's injector) sends `owner`, `group` and `mode` on every request; the backend applies them as given.
- **Injection only adds.** An existing path gives `path_exists`. The freeze rule against the seen-ledger is the main check; the backend's check is the second, independent one.
- Missing parent folders are created with the **file's uid/gid and mode `0750`**.
- `mtime` can be set; **`ctime` and birth time cannot be backdated.**
- Paths must be absolute and normalized, with no `..`. A path that reaches a root **through a symlink is refused**, because the decoy filesystem is attacker-controlled. Setuid/setgid modes are refused. Maximum 5 MiB per file.

## 8. Not decided here

- **SSH host keys** inside each container, and how they relate to the fixed host key the proxies present. To discuss with A.
- Realistic `last`/`lastlog`/`auth.log` content for the five accounts (a fresh container shows no logins). Owner: C; B only provides the injection path.

## Questions and status

| # | Question | Ask | Status |
| --- | --- | --- | --- |
| L1 | Base image | C | **ANSWERED by the Universe: Debian 12** (not Ubuntu 24.04). C to tick. |
| L2 | Final accounts and sudo | A, C | **PARTLY ANSWERED:** `deploy`, 5 staff, no `admin`/`backup` shell users. **OPEN:** sudo for `mfahmy`, `yadel`; which accounts can log in. |
| L3 | App paths and owner | C | **OPEN**, proposal in section 3 |
| L4 | Injection roots | C | Proposal in section 7, in the code since Phase 0. C to tick. |
| L5 | What exists in the base image | C | **OPEN**, proposal in section 5 |
| L6 | Full list of web paths | C | **ANSWERED** (section 4) |
| L7 | Timezone | B, C | **ANSWERED: UTC** |
| L8 | Is there a `.env`-style file on the container disk? | C | **OPEN** (section 3) |
| L9 | Sync-status file path, format and who refreshes it (Backend Q8) | C | **OPEN** |

## Change log

| Version | Date | Change |
| --- | --- | --- |
| 0.1 | 2026-11-29 | First draft |
| 0.2 | 2026-12-06 | Debian 12; hostname and company from the Universe; accounts rebuilt from `company.json` (no `admin` or `backup` OS users, five staff added); `.env` is Edge-owned; database naming rule; web paths from C's routes (L6); UTC (L7); spike rules for injection; open points L8, L9 |