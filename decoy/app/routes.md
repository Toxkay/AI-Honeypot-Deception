# Portal routes and the observable map

Phase 0. Nine pages. This file is the source for `app/observables.py`, which the
freeze check consumes — it is an input to a safety decision, not documentation.

## The in-fiction reason the portal is read-only

The portal on `alex-app01` is a **reporting mirror** of the ERP on `alex-db01`. It
renders synced data and writes nothing locally. This single piece of fiction is what
makes the rest coherent:

- the database is read-only, so injection is the only way content arrives
- `audit_log` is synced content, frozen at the last sync, not a live log
- sessions are signed cookies, so there is no session table to write
- the dashboard shows a sync status rather than live figures

## Page inventory

| # | Page | Auth | Tables read | Aggregates | Pagination | Freeze unit on serve |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `GET /login` | no | none | no | no | none |
| 2 | `GET /` dashboard | yes | **none** | no | no | none |
| 3 | `GET /customers?q=&page=` | yes | customers | yes (total, page count) | 25, `name ASC, id ASC` | table `customers` |
| 4 | `GET /customers/<code>` | yes | customers, orders, invoices | scoped only | none | the customer row + slice `(orders, customer_id)` + slices `(invoices, order_id)` for each linked order (fail-closed to related tables if IDs are unresolved) |
| 5 | `GET /orders?status=&page=` | yes | orders | yes | 25, `booked_at DESC, id DESC` | table `orders` |
| 6 | `GET /orders/<ref>` | yes | orders, customers | no | none | the two rows |
| 7 | `GET /invoices?status=&page=` | yes | invoices | yes (total, sum) | 25, `issued_at DESC, id DESC` | table `invoices` |
| 8 | `GET /invoices/<invoice_no>` | yes | invoices, orders, customers | no | none | the three rows |
| 9 | `GET /admin` | yes + admin | users, api_keys, audit_log | yes | audit only, 50 newest | tables `users`, `api_keys`, `audit_log` |

`/customers` is the injectable route. `/admin` is gated by the weak login.

### Why the freeze units differ

The unit is the **query scope**, not the table, whenever the scope is fixed and
independent of table growth.

- A paginated list has whole-table scope. Its total and page count change when a row
  is inserted anywhere, so serving it freezes the table.
- A detail page's related list has scope `(orders, customer_id = X)`, renders every
  matching row, and has no whole-table aggregate. Adding an order for a *different*
  customer provably cannot change it. So serving it freezes the slice, and orders for
  other customers remain injectable. This is where the database headroom survives.
- `/admin` renders `api_keys` with **masked** values (label, service, last 4). The
  listing is still an observation of the table, so the table freezes; masking does
  not buy headroom. It buys engagement: full values require SQL injection.

### The dashboard reads no database

A live "newest five orders" panel would freeze the whole `orders` table on the first
authenticated request. The dashboard instead renders a sync-status panel from a
static status file plus navigation.

No counts anywhere on it. If a count were shown, both dating choices for an injected
row would contradict it: dated after the sync, the row should not be in a mirror
synced only to that point; dated before it, the count should have included it. So:
no counts, and injected transactional rows are dated **at or before** the last sync.

## Non-page endpoints

| Endpoint | Notes |
| --- | --- |
| `POST /login` | reads `users`; sets a signed cookie; no DB write |
| `GET /logout` | clears the cookie, redirects to `/login` |
| `GET /static/<path>` | CSS, one logo. No user input in the path resolution |
| `GET /healthz` | plain `ok`, for the controller |
| any unmatched path | the 404 page |

## Edge-owned paths

| Path | Owner | Rule |
| --- | --- | --- |
| `/.env` | Edge | never forwarded to the app; the app has no such route |
| `/robots.txt` | Edge | never forwarded |
| `/login`, 404 page | Edge **before** allocation, app **after** | **must be byte-identical** |

That last row is a freeze requirement, not a cosmetic one. The attacker fetches
`/login` before a decoy exists and again after. If the two responses differ, content
he already saw has changed. So the login template and the 404 template are handoffs
to A along with `/.env`. Response headers are normalised by the Edge, which already
presents one fixed identity.

`/.env` the URL and any `.env` file on the container filesystem are different objects
in different namespaces. The app's web root contains no `.env`.

## Rendering rules

These exist because a re-served page must be byte-identical.

1. **Absolute timestamps only.** Never "3 days ago" — a relative render changes with
   the clock and breaks freeze on a page he already saw.
2. **No rendered value derived from `now()`.** The last-sync time comes from the
   static status file. **[confirm]** the controller refreshes that file at allocation
   so it looks fresh; if it does not, staleness is a documented residual.
3. **No per-request randomness in HTML.** No CSRF token, no nonce, no request id in
   the body. A CSRF token would make `/login` differ on every fetch.
4. **Every list has a total order**, ending in a unique tiebreaker (`id`). Without
   it, pagination is unstable and the same page can render differently.
5. Fixed page size 25. No user-selectable page size in Phase 1.
6. No build hash, version string or year in the footer that could change between
   the bait render and the app render.

## What `observables.py` exposes per route

| Field | Why the freeze check needs it |
| --- | --- |
| `path`, `method` | to match an observation to a route |
| `auth_required` | an unauthenticated hit is a redirect, not a table observation |
| `tables` | which tables the response touched |
| `scope` | `table` or `(table, column, value)` — determines the freeze unit |
| `projection` | `full`, `partial`, `masked`, `single_row` |
| `aggregates` | whether a count or sum is rendered, and over what scope |
| `paginated`, `page_size`, `sort` | ordering and page totals shift on insert |
| `bounded` | whether the result set is provably independent of table growth |
| `injectable` | marks `/customers`; a non-plain `q` freezes the whole datastore |

## Authentication and the ledger

`/customers` is post-auth. An unauthenticated request returns a redirect to `/login`,
which is **not** an observation of the `customers` table. The ledger must record the
redirect and nothing more, or the table would be frozen by a request that never read
it.

### Detail-page 404 absent-key freeze & fail-closed resolution

- A `404` on `/customers/<code>`, `/orders/<ref>`, or `/invoices/<invoice_no>` freezes
  that specific **absent lookup key** (`absent_row` on `(customers, code, <code>)`,
  `(orders, ref, <ref>)`, or `(invoices, invoice_no, <invoice_no>)`) so sequential IDs
  observed as `404` cannot later be injected and flip to `200`.
- When resolving a `200` detail page without pre-resolved `entity_ids`, `observables.py`
  **fails closed** by freezing the related tables (`orders` + `invoices` for
  `customer_detail`, `customers` for `order_detail`, `orders` + `customers` for
  `invoice_detail`) rather than leaving them injectable.

## Container deploy manifest (`/opt/portal`)

Only the runtime application files are deployed into `/opt/portal` in `golden-base`:

- **Ship:** `__init__.py`, `app.py`, `db.py`, `wsgi.py`, `templates/`, `static/`,
  `requirements.txt` (plus seeded `data/portal.db` and `data/sync_status.json`).
- **Never ship into the container:** `observables.py`, `routes.md`, or `__pycache__/`.
