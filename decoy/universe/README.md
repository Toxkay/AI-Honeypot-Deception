# Vessara Logistics — Universe summary (Phase 0)

Source of truth for values: `company.json`. Read that, not this file.

## The company

Vessara Logistics S.A.E. — freight forwarding and customs brokerage, founded 2016, HQ Alexandria,
with a Cairo office and a Port Said desk. Four departments: Operations, Finance, IT, Accounts and
Sales. Business-to-business: corporate accounts around the Mediterranean, not consumers.

The decoy host is `alex-app01.corp.vessara.com`: Debian 12, running the Operations Portal and SSH for
ops staff. Every other host exists in the fiction only.

## Identity facts vs population facts

This is the rule that decides where a fact lives.

- **Identity facts** — company name, domain, sites, staff and their usernames, service accounts,
  hostnames, project codes, naming patterns, vocabulary. Small, curated, live in `company.json`,
  and **never change**. Extend only by appending.
- **Population facts** — customers, orders, invoices, audit rows. Large, mechanical, produced by the
  constructive generators at build time from a seed, written to the portal database, and recorded in
  `manifest.json`, which loads them into World State.

The twelve customers in `company.json` are **anchor accounts**: the ones that show up in notes,
emails, logs and configs. The builder adds the rest deterministically. You do not need to write them,
and you should not invent them by hand.

If you need to know whether a customer code or an order reference is already taken, that is a
**World State** question, not a `company.json` question.

## Build time vs run time

- **Build time is constructive only. The LLM is never called.** The image must be reproducible from
  a seed, and there is no attacker to tailor to yet.
- **Run time** is LLM → constructive → static fallback, per attacker profile.

So the fallback files you write are **runtime artifacts**. They are not base-image content.

## Rules for fallback files

1. Use names, usernames, hostnames and project codes exactly as they appear in `company.json`.
   Do not invent a staff member; if you need one, ask for it to be appended.
2. Any new customer, order or invoice must follow the `patterns` block and the
   `generation.customer_name` grammar.
3. Dates fall between 2016-03-14 and the deployment date, and never precede the event they reference.
   A log line about a backup cannot predate the backup job.
4. Use only values from `vocabulary` for statuses, ports, tiers and currencies.
5. No real company names, real domains, real carriers, real government systems, no external URLs.
6. Secrets look real but are invalid or canary-backed, and match `services[].key_format`.
7. Credentials meant to be **used** must point at the local host. A credential for a
   `presence: "referenced"` host is a dead breadcrumb.
8. **Never name the portal database engine in prose or configs.** Call it "the portal database".
   The engine may change, and an artifact that names it would become a contradiction. Engine names
   are fine for referenced hosts, which the attacker cannot inspect.

## Name safety at scale

Generated customer names come from a coined-root-plus-sector grammar, so they are systematically
unlikely to be real. The builder derives a domain per customer and runs a bulk DNS/WHOIS check;
any name whose domain resolves is regenerated. Anchors are checked once, by hand.

## Tone

Small company, informal internal notes, mixed English with occasional Arabic transliteration in chat
logs. Not enterprise-polished. Repetitive template prose is the known weak spot — vary sentence
structure.
