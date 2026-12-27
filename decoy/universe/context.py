"""Read-only Universe context provider for Vessara Logistics S.A.E.

Loads ``decoy/universe/company.json`` and projects a compact, JSON-serializable
slice for downstream prompts and validation without ever including secrets or
passwords.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

DEFAULT_COMPANY_PATH = Path(__file__).resolve().parent / "company.json"

_IDENTITY_KEYS: tuple[str, ...] = (
    "legal_name",
    "short_name",
    "sector",
    "domain",
    "internal_domain",
    "founded",
    "headquarters",
    "tagline",
    "tax_id",
    "customs_broker_licence",
)

_PATTERN_KEYS: tuple[str, ...] = (
    "username",
    "email",
    "hostname",
    "fqdn",
    "project_code",
    "customer_code",
    "order_ref",
    "invoice_no",
    "aws_key",
    "internal_api_key",
)

_FORBIDDEN_KEYS: tuple[str, ...] = (
    "real_org_names",
    "real_domains",
    "real_carrier_names",
    "real_government_systems",
    "external_urls",
    "engine_names_for_local_host",
)


def load_company_universe(path: str | Path | None = None) -> dict[str, Any]:
    """Load and parse ``company.json`` from disk."""
    target = Path(path) if path is not None else DEFAULT_COMPANY_PATH
    return json.loads(target.read_text(encoding="utf-8"))


def build_universe_slice(
    company: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a compact, read-only JSON-serializable slice of ``company.json``.

    Includes curated identity facts, hosts, staff, service-account metadata,
    projects, anchor customers, service key format names, cloud config,
    timeline, non-secret naming patterns, vocabulary, and forbidden rules.
    Never exposes passwords, password hashes, or live secret values.
    """
    data = dict(company) if company is not None else load_company_universe()

    identity_raw = data.get("identity", {})
    identity = {k: identity_raw[k] for k in _IDENTITY_KEYS if k in identity_raw}

    sites = [
        {
            "code": str(s["code"]),
            "city": str(s["city"]),
            "country": str(s["country"]),
            "role": str(s["role"]),
            "opened": str(s["opened"]),
        }
        for s in data.get("sites", ())
    ]

    departments = [
        {"code": str(d["code"]), "name": str(d["name"])}
        for d in data.get("departments", ())
    ]

    hosts = [
        {
            "hostname": str(h["hostname"]),
            "fqdn": str(h["fqdn"]),
            "role": str(h["role"]),
            "site": str(h["site"]),
            "os": str(h["os"]),
            "presence": str(h["presence"]),
            "since": str(h["since"]),
        }
        for h in data.get("hosts", ())
    ]

    staff = [
        {
            "id": str(member["id"]),
            "first": str(member["first"]),
            "last": str(member["last"]),
            "username": str(member["username"]),
            "email": str(member["email"]),
            "role": str(member["role"]),
            "dept": str(member["dept"]),
            "site": str(member["site"]),
            "started": str(member["started"]),
            "shell_access": bool(member["shell_access"]),
            "reports_to": member.get("reports_to"),
        }
        for member in data.get("staff", ())
    ]

    service_accounts = [
        {
            "username": str(acct["username"]),
            "kind": str(acct["kind"]),
            "purpose": str(acct["purpose"]),
            "shell_access": bool(acct["shell_access"]),
            "privileged": bool(acct["privileged"]),
            "created": str(acct["created"]),
        }
        for acct in data.get("service_accounts", ())
    ]

    projects = [
        {
            "code": str(proj["code"]),
            "name": str(proj["name"]),
            "lead": str(proj["lead"]),
            "dept": str(proj["dept"]),
            "started": str(proj["started"]),
            "status": str(proj["status"]),
        }
        for proj in data.get("projects", ())
    ]

    customers = [
        {
            "code": str(cust["code"]),
            "name": str(cust["name"]),
            "city": str(cust["city"]),
            "country": str(cust["country"]),
            "contact": str(cust["contact"]),
            "email": str(cust["email"]),
            "tier": str(cust["tier"]),
            "since": str(cust["since"]),
        }
        for cust in data.get("customers", ())
    ]

    services = [
        {
            "label": str(svc["label"]),
            "purpose": str(svc["purpose"]),
            "key_format": str(svc["key_format"]),
            "owner": str(svc["owner"]),
            "introduced": str(svc["introduced"]),
        }
        for svc in data.get("services", ())
    ]

    cloud_raw = data.get("cloud", {})
    cloud = {
        "provider": str(cloud_raw["provider"]),
        "region": str(cloud_raw["region"]),
        "backup_bucket": str(cloud_raw["backup_bucket"]),
        "backup_prefix": str(cloud_raw["backup_prefix"]),
        "adopted": str(cloud_raw["adopted"]),
    }

    timeline = [
        {"date": str(ev["date"]), "event": str(ev["event"])}
        for ev in data.get("timeline", ())
    ]

    patterns_raw = data.get("patterns", {})
    patterns = {k: str(patterns_raw[k]) for k in _PATTERN_KEYS if k in patterns_raw}

    vocab_raw = data.get("vocabulary", {})
    vocabulary = {str(k): list(v) for k, v in vocab_raw.items()}

    forbidden_raw = data.get("forbidden", {})
    forbidden = {
        k: bool(forbidden_raw[k]) for k in _FORBIDDEN_KEYS if k in forbidden_raw
    }

    return {
        "identity": identity,
        "sites": sites,
        "departments": departments,
        "hosts": hosts,
        "staff": staff,
        "service_accounts": service_accounts,
        "projects": projects,
        "customers": customers,
        "services": services,
        "cloud": cloud,
        "timeline": timeline,
        "patterns": patterns,
        "vocabulary": vocabulary,
        "forbidden": forbidden,
    }
