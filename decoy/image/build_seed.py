"""Deterministic database seeder for the Vessara Operations Portal.

Reads ``decoy/universe/company.json`` and ``decoy/image/schema.sql`` to build a
reproducible portal database with explicit integer primary keys, default
``sync_status.json``, and an outside-the-cage ``manifest.json`` for World State.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import random
import re
import sqlite3
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_COMPANY_PATH = REPO_ROOT / "decoy" / "universe" / "company.json"
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"
DEFAULT_GATE_PATH = REPO_ROOT / "edge" / "gate.yaml"

TARGET_CUSTOMERS = 150
TARGET_ORDERS = 600
TARGET_INVOICES = 600
TARGET_AUDIT_LOG = 300
PBKDF2_ITERATIONS = 600_000
ISO_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

_LOCALES: tuple[dict[str, Any], ...] = (
    {
        "country": "EG",
        "cities": (
            "Alexandria",
            "Cairo",
            "Port Said",
            "Suez",
            "Damietta",
            "10th of Ramadan",
        ),
        "phone_prefix": "+20 2 5550",
        "first_names": (
            "Tamer",
            "Nadia",
            "Khaled",
            "Mona",
            "Bassem",
            "Farida",
            "Wael",
            "Riham",
        ),
        "last_names": (
            "Soliman",
            "Hegazy",
            "Barakat",
            "El-Sayed",
            "Farouk",
            "Morsy",
            "Shawky",
        ),
    },
    {
        "country": "LB",
        "cities": ("Beirut", "Tripoli", "Sidon"),
        "phone_prefix": "+961 1 555",
        "first_names": ("Rami", "Carla", "Jad", "Nadine", "Tarek", "Samar"),
        "last_names": ("Haddad", "Aoun", "Gemayel", "Fares", "Nassar", "Khoury"),
    },
    {
        "country": "TR",
        "cities": ("Izmir", "Mersin", "Istanbul", "Bursa"),
        "phone_prefix": "+90 232 555",
        "first_names": ("Emre", "Selin", "Kerem", "Zeynep", "Burak", "Defne"),
        "last_names": ("Demir", "Kaya", "Yildiz", "Sahin", "Aydin", "Arslan"),
    },
    {
        "country": "IT",
        "cities": ("Trieste", "Genoa", "Naples", "Livorno"),
        "phone_prefix": "+39 040 555",
        "first_names": ("Marco", "Chiara", "Luca", "Elena", "Matteo", "Sofia"),
        "last_names": ("Conti", "Moretti", "Rinaldi", "Lombardi", "Barbieri", "Gallo"),
    },
    {
        "country": "CY",
        "cities": ("Limassol", "Larnaca", "Nicosia"),
        "phone_prefix": "+357 25 555",
        "first_names": ("Nikos", "Eleni", "Christos", "Maria", "Giorgos"),
        "last_names": ("Ioannou", "Georgiou", "Papadopoulos", "Charalambous"),
    },
    {
        "country": "TN",
        "cities": ("Tunis", "Sfax", "Sousse"),
        "phone_prefix": "+216 71 555",
        "first_names": ("Mehdi", "Ines", "Sami", "Amira", "Yassine"),
        "last_names": ("Trabelsi", "Gharbi", "Jaziri", "Mansouri", "Bouazizi"),
    },
    {
        "country": "ES",
        "cities": ("Valencia", "Barcelona", "Algeciras"),
        "phone_prefix": "+34 96 555",
        "first_names": ("Carlos", "Lucia", "Javier", "Carmen", "Mateo"),
        "last_names": ("Navarro", "Serrano", "Molina", "Ortega", "Vidal"),
    },
    {
        "country": "GR",
        "cities": ("Piraeus", "Thessaloniki", "Patras"),
        "phone_prefix": "+30 210 555",
        "first_names": ("Kostas", "Sofia", "Dimitris", "Katerina", "Petros"),
        "last_names": ("Nikolaidis", "Vasilakis", "Alexiou", "Oikonomou"),
    },
)

_SECTOR_CARGO: dict[str, tuple[str, ...]] = {
    "Textiles": (
        "Dyed cotton fabric rolls",
        "Woven garment cartons",
        "Industrial polyester yarn pallets",
    ),
    "Foods": (
        "Packaged olive oil drums",
        "Canned tomato paste cases",
        "Dried pasta bulk cartons",
    ),
    "Chemicals": (
        "Industrial soda ash bags",
        "Polymer resin granules",
        "Water-treatment reagents",
    ),
    "Ceramics": (
        "Glazed porcelain floor tiles",
        "Sanitaryware ceramic crates",
        "Refractory kiln bricks",
    ),
    "Pharma": (
        "Blister packaging film rolls",
        "Medical glass vial cartons",
        "Sterile saline pallets",
    ),
    "Agro": (
        "Processed citrus concentrate",
        "Animal feed protein pellets",
        "Irrigation drip tubing",
    ),
    "Paper": (
        "Kraft linerboard reels",
        "Corrugated carton sheets",
        "Uncoated printing paper",
    ),
    "Electronics": (
        "Low-voltage switchgear assemblies",
        "LED luminaire housings",
        "Control panel enclosures",
    ),
    "Marine": (
        "Marine anti-fouling coatings",
        "Mooring hawser coils",
        "Deck valve assemblies",
    ),
    "Furniture": (
        "Flat-pack timber panels",
        "Upholstered seating frames",
        "Laminated office cabinetry",
    ),
    "Steel": (
        "Cold-rolled steel coils",
        "Galvanized pipe bundles",
        "Structural angle sections",
    ),
    "Plastics": (
        "HDPE blow-molding resin",
        "Thermoformed food trays",
        "PVC conduit bundles",
    ),
    "Glass": (
        "Tempered architectural glass",
        "Amber beverage bottle pallets",
        "Float glass crated sheets",
    ),
    "Home Goods": (
        "Stainless cookware cartons",
        "Woven floor rug bales",
        "Household storage bins",
    ),
    "Dates": (
        "Sorted Siwa date cartons",
        "Vacuum-packed date paste",
        "Confectionery date boxes",
    ),
}

_SERVICE_SCOPES: dict[str, str] = {
    "portal_admin_api": "portal:read,portal:sync",
    "carrier_tracking": "tracking:read",
    "customs_efile": "customs:read,customs:submit",
    "s3_backups": "s3:PutObject,s3:ListBucket",
    "sms_notify": "sms:send",
}


def parse_iso_utc(value: str) -> datetime:
    """Parse ``YYYY-MM-DD`` or ``YYYY-MM-DDTHH:MM:SSZ`` into an aware UTC datetime."""
    if len(value) == 10:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC)
    return datetime.strptime(value, ISO_UTC_FORMAT).replace(tzinfo=UTC)


def format_iso_utc(dt: datetime) -> str:
    """Format an aware datetime as canonical ``YYYY-MM-DDTHH:MM:SSZ``."""
    return dt.astimezone(UTC).strftime(ISO_UTC_FORMAT)


def _random_dt_between(
    rng: random.Random, start_dt: datetime, end_dt: datetime
) -> datetime:
    if start_dt > end_dt:
        raise ValueError(f"start_dt {start_dt!r} exceeds end_dt {end_dt!r}")
    span = int((end_dt - start_dt).total_seconds())
    if span == 0:
        return start_dt
    return start_dt + timedelta(seconds=rng.randint(0, span))


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def resolve_admin_password(
    admin_password: str | None, gate_path: Path | None = DEFAULT_GATE_PATH
) -> str:
    """Resolve the admin password from CLI arg, env var, or edge/gate.yaml."""
    if admin_password:
        return admin_password
    env_pw = os.environ.get("PORTAL_ADMIN_PASSWORD")
    if env_pw:
        return env_pw
    if gate_path is not None and gate_path.is_file():
        import yaml

        gate_data = yaml.safe_load(gate_path.read_text(encoding="utf-8")) or {}
        for entry in gate_data.get("bait_fixed", []):
            if entry.get("username") == "admin" and entry.get("password"):
                return str(entry["password"])
    raise ValueError(
        "Admin password not provided. Pass --admin-password, set PORTAL_ADMIN_PASSWORD, "
        "or provide an edge/gate.yaml with a bait_fixed 'admin' entry."
    )


def hash_password(password: str, rng: random.Random) -> str:
    """Produce a deterministic Werkzeug-compatible pbkdf2:sha256 hash."""
    salt_hex = rng.randbytes(16).hex()
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()
    return f"pbkdf2:sha256:{PBKDF2_ITERATIONS}${salt_hex}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a pbkdf2:sha256 hash."""
    method, salt_str, expected_hex = stored_hash.split("$", 2)
    scheme, algo, iter_str = method.split(":", 2)
    if scheme != "pbkdf2" or algo != "sha256":
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_str.encode("utf-8"),
        int(iter_str),
    ).hex()
    return hmac.compare_digest(digest, expected_hex)


def _generate_key_value(
    key_format: str, patterns: dict[str, str], rng: random.Random
) -> str:
    if key_format == "aws_key":
        pattern = patterns["aws_key"]
        prefix = pattern.split("[", 1)[0]
        if prefix == "AKIA":
            raise ValueError("aws_key pattern must not use real provider prefix 'AKIA'")
        alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        value = prefix + "".join(rng.choice(alphabet) for _ in range(16))
    elif key_format == "internal_api_key":
        pattern = patterns["internal_api_key"]
        prefix = pattern.split("[", 1)[0]
        alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
        value = prefix + "".join(rng.choice(alphabet) for _ in range(24))
    else:
        raise ValueError(f"Unsupported key_format: {key_format!r}")

    if not re.fullmatch(pattern, value):
        raise ValueError(f"Generated key {value!r} failed pattern {pattern!r}")
    return value


def _build_users(
    company: dict[str, Any],
    admin_password: str,
    last_sync_dt: datetime,
    rng: random.Random,
    *,
    skip_password_hashing: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    dept_names = {d["code"]: d["name"] for d in company["departments"]}
    users: list[dict[str, Any]] = []
    staff_id_map: dict[str, int] = {}

    for idx, member in enumerate(company["staff"], start=1):
        created_dt = parse_iso_utc(member["started"]).replace(hour=9)
        if created_dt > last_sync_dt:
            raise ValueError(
                f"Staff {member['username']} created_at exceeds last_sync_at"
            )
        login_window_start = max(created_dt, last_sync_dt - timedelta(days=30))
        last_login_at = (
            format_iso_utc(_random_dt_between(rng, login_window_start, last_sync_dt))
            if idx % 5 != 0
            else None
        )
        # Staff passwords are unknown random secrets; never stored or logged.
        random_secret = rng.randbytes(32).hex()
        if skip_password_hashing:
            # Draw the exact same 16-byte salt as hash_password() to preserve PRNG parity.
            rng.randbytes(16)
            password_hash = ""
        else:
            password_hash = hash_password(random_secret, rng)
        users.append(
            {
                "id": idx,
                "username": member["username"],
                "email": member["email"],
                "full_name": f"{member['first']} {member['last']}",
                "job_title": member["role"],
                "department": dept_names[member["dept"]],
                "site_code": member["site"],
                "is_active": 1,
                "is_admin": 0,
                "password_hash": password_hash,
                "created_at": format_iso_utc(created_dt),
                "last_login_at": last_login_at,
                "_created_dt": created_dt,
            }
        )
        staff_id_map[member["id"]] = idx

    admin_acct = next(
        (acct for acct in company["service_accounts"] if acct["username"] == "admin"),
        None,
    )
    if admin_acct is None:
        raise ValueError("company.json service_accounts missing 'admin' entry")

    admin_created_dt = parse_iso_utc(admin_acct["created"]).replace(hour=9)
    if admin_created_dt > last_sync_dt:
        raise ValueError("Admin account created_at exceeds last_sync_at")

    admin_login_dt = _random_dt_between(
        rng,
        max(admin_created_dt, last_sync_dt - timedelta(days=7)),
        last_sync_dt,
    )
    if skip_password_hashing:
        rng.randbytes(16)
        admin_password_hash = ""
    else:
        admin_password_hash = hash_password(admin_password, rng)
    users.append(
        {
            "id": len(users) + 1,
            "username": "admin",
            "email": f"admin@{company['identity']['domain']}",
            "full_name": "Portal Administrator",
            "job_title": "Portal Administrator",
            "department": dept_names["it"],
            "site_code": "alex",
            "is_active": 1,
            "is_admin": 1,
            "password_hash": admin_password_hash,
            "created_at": format_iso_utc(admin_created_dt),
            "last_login_at": format_iso_utc(admin_login_dt),
            "_created_dt": admin_created_dt,
        }
    )
    return users, staff_id_map


def _build_customers(
    company: dict[str, Any],
    last_sync_dt: datetime,
    rng: random.Random,
    target_count: int = TARGET_CUSTOMERS,
) -> list[dict[str, Any]]:
    tiers = set(company["vocabulary"]["customer_tiers"])
    customers: list[dict[str, Any]] = []
    seen_names: set[str] = set()

    for idx, anchor in enumerate(company["customers"], start=1):
        if anchor["tier"] not in tiers:
            raise ValueError(
                f"Anchor customer {anchor['code']} has invalid tier {anchor['tier']!r}"
            )
        created_dt = parse_iso_utc(anchor["since"]).replace(hour=9)
        if created_dt > last_sync_dt:
            raise ValueError(
                f"Anchor customer {anchor['code']} created_at exceeds last_sync_at"
            )
        domain = anchor["email"].split("@", 1)[1]
        sector = anchor["name"].split()[-1]
        customers.append(
            {
                "id": idx,
                "code": anchor["code"],
                "name": anchor["name"],
                "domain": domain,
                "city": anchor["city"],
                "country": anchor["country"],
                "contact_name": anchor["contact"],
                "contact_email": anchor["email"],
                "contact_phone": anchor["phone"],
                "tier": anchor["tier"],
                "created_at": format_iso_utc(created_dt),
                "_created_dt": created_dt,
                "_sector": sector,
                "_is_anchor": True,
            }
        )
        seen_names.add(anchor["name"].lower())

    name_spec = company["generation"]["customer_name"]
    candidates = [
        (root, sector) for root in name_spec["roots"] for sector in name_spec["sectors"]
    ]
    rng.shuffle(candidates)

    min_created = parse_iso_utc("2017-01-01").replace(hour=9)
    max_created = last_sync_dt - timedelta(days=7)
    tier_choices = ("gold", "silver", "bronze")
    tier_weights = (20, 35, 45)
    for tier in tier_choices:
        if tier not in tiers:
            raise ValueError(
                f"Missing expected tier {tier!r} in vocabulary.customer_tiers"
            )

    next_id = len(customers) + 1
    for root, sector in candidates:
        if next_id > target_count:
            break
        full_name = f"{root} {sector}"
        if not full_name.isascii() or full_name.lower() in seen_names:
            continue
        seen_names.add(full_name.lower())

        locale = rng.choice(_LOCALES)
        first = rng.choice(locale["first_names"])
        last = rng.choice(locale["last_names"])
        domain = f"{_slug(root)}.com"
        email_local = f"{_slug(first)}.{_slug(last)}"
        phone = f"{locale['phone_prefix']} {200 + next_id:03d}"
        created_dt = _random_dt_between(rng, min_created, max_created).replace(
            minute=0, second=0
        )

        customers.append(
            {
                "id": next_id,
                "code": f"CUS-{next_id:04d}",
                "name": full_name,
                "domain": domain,
                "city": rng.choice(locale["cities"]),
                "country": locale["country"],
                "contact_name": f"{first} {last}",
                "contact_email": f"{email_local}@{domain}",
                "contact_phone": phone,
                "tier": rng.choices(tier_choices, weights=tier_weights, k=1)[0],
                "created_at": format_iso_utc(created_dt),
                "_created_dt": created_dt,
                "_sector": sector,
                "_is_anchor": False,
            }
        )
        next_id += 1

    if len(customers) != target_count:
        raise RuntimeError(
            f"Generated {len(customers)} customers, expected {target_count}"
        )
    return customers


def _build_orders(
    company: dict[str, Any],
    customers: list[dict[str, Any]],
    users: list[dict[str, Any]],
    last_sync_dt: datetime,
    rng: random.Random,
    target_count: int = TARGET_ORDERS,
) -> list[dict[str, Any]]:
    vocab = company["vocabulary"]
    ports: list[str] = list(vocab["ports"])
    container_types: list[str] = list(vocab["container_types"])
    allowed_statuses = set(vocab["order_status"])
    staff_users = [u for u in users if u["is_admin"] == 0]

    candidates: list[dict[str, Any]] = []
    # Guarantee every customer has at least one order, then distribute the rest.
    customer_pool: list[dict[str, Any]] = list(customers)
    while len(customer_pool) < target_count:
        customer_pool.append(rng.choice(customers))
    rng.shuffle(customer_pool)

    for customer in customer_pool[:target_count]:
        eligible_staff = [
            u
            for u in staff_users
            if u["_created_dt"] <= last_sync_dt - timedelta(days=3)
        ]
        creator = rng.choice(eligible_staff)
        earliest_booked = max(
            customer["_created_dt"] + timedelta(hours=1),
            creator["_created_dt"] + timedelta(hours=1),
            parse_iso_utc("2022-01-01"),
        )
        if earliest_booked > last_sync_dt - timedelta(hours=1):
            earliest_booked = max(customer["_created_dt"], creator["_created_dt"])
        booked_dt = _random_dt_between(
            rng, earliest_booked, last_sync_dt - timedelta(hours=1)
        )

        origin_port, destination_port = rng.sample(ports, 2)
        age_days = (last_sync_dt - booked_dt).total_seconds() / 86400.0

        if age_days >= 30:
            status = rng.choices(
                ("delivered", "delayed", "cleared"), weights=(88, 7, 5), k=1
            )[0]
        elif age_days >= 10:
            status = rng.choices(
                ("delivered", "cleared", "at_customs", "in_transit", "delayed"),
                weights=(45, 20, 15, 10, 10),
                k=1,
            )[0]
        elif age_days >= 3:
            status = rng.choices(
                (
                    "booked",
                    "in_transit",
                    "at_customs",
                    "cleared",
                    "delayed",
                    "delivered",
                ),
                weights=(15, 35, 25, 15, 5, 5),
                k=1,
            )[0]
        else:
            status = rng.choices(
                ("booked", "in_transit", "at_customs"), weights=(55, 35, 10), k=1
            )[0]

        if status not in allowed_statuses:
            raise ValueError(f"Order status {status!r} not in vocabulary.order_status")

        eta_dt = booked_dt + timedelta(days=rng.randint(5, 24))
        if status == "delivered":
            min_delivered = min(booked_dt + timedelta(days=2), last_sync_dt)
            max_delivered = min(eta_dt + timedelta(days=3), last_sync_dt)
            if min_delivered > max_delivered:
                min_delivered = booked_dt
            delivered_dt = _random_dt_between(rng, min_delivered, max_delivered)
            delivered_at: str | None = format_iso_utc(delivered_dt)
        else:
            delivered_at = None

        sector_cargo = _SECTOR_CARGO.get(
            customer["_sector"], ("Palletized commercial freight",)
        )
        candidates.append(
            {
                "customer_id": customer["id"],
                "created_by": creator["id"],
                "origin_port": origin_port,
                "destination_port": destination_port,
                "container_type": rng.choice(container_types),
                "container_count": rng.randint(1, 12),
                "cargo_description": rng.choice(sector_cargo),
                "status": status,
                "booked_at": format_iso_utc(booked_dt),
                "eta_at": format_iso_utc(eta_dt),
                "delivered_at": delivered_at,
                "_booked_dt": booked_dt,
            }
        )

    # Sort chronologically before assigning sequential IDs and order_ref.
    candidates.sort(
        key=lambda o: (
            o["_booked_dt"],
            o["customer_id"],
            o["created_by"],
            o["origin_port"],
        )
    )

    month_seq: dict[tuple[int, int], int] = defaultdict(int)
    orders: list[dict[str, Any]] = []
    for idx, item in enumerate(candidates, start=1):
        bdt = item["_booked_dt"]
        ym = (bdt.year, bdt.month)
        month_seq[ym] += 1
        item["id"] = idx
        item["ref"] = f"VSL{bdt.year % 100:02d}{bdt.month:02d}-{month_seq[ym]:04d}"
        orders.append(item)
    return orders


def _build_invoices(
    company: dict[str, Any],
    orders: list[dict[str, Any]],
    last_sync_dt: datetime,
    rng: random.Random,
    target_count: int = TARGET_INVOICES,
) -> list[dict[str, Any]]:
    vocab = company["vocabulary"]
    allowed_statuses = set(vocab["invoice_status"])
    allowed_currencies = set(vocab["currencies"])
    currencies = ("USD", "EUR", "EGP")
    currency_weights = (50, 25, 25)
    for cur in currencies:
        if cur not in allowed_currencies:
            raise ValueError(f"Currency {cur!r} missing from vocabulary.currencies")

    if target_count > len(orders):
        raise ValueError("target_count for invoices cannot exceed number of orders")

    candidates: list[dict[str, Any]] = []
    for order in orders[:target_count]:
        booked_dt = order["_booked_dt"]
        max_issue = min(booked_dt + timedelta(days=5), last_sync_dt)
        issued_dt = _random_dt_between(rng, booked_dt, max_issue)
        due_dt = issued_dt + timedelta(days=rng.choice((15, 30, 45)))

        order_status = order["status"]
        can_pay = order_status != "cancelled"
        is_overdue_eligible = due_dt < last_sync_dt

        if not can_pay:
            status = (
                "overdue"
                if is_overdue_eligible and rng.random() < 0.35
                else rng.choice(("draft", "issued"))
            )
        elif order_status == "delivered" and issued_dt <= last_sync_dt - timedelta(
            days=10
        ):
            if is_overdue_eligible:
                status = rng.choices(
                    ("paid", "overdue", "issued"), weights=(78, 12, 10), k=1
                )[0]
            else:
                status = rng.choices(("paid", "issued"), weights=(82, 18), k=1)[0]
        elif is_overdue_eligible:
            status = rng.choices(
                ("paid", "overdue", "issued"), weights=(45, 35, 20), k=1
            )[0]
        elif (last_sync_dt - issued_dt).days < 3:
            status = rng.choices(
                ("draft", "issued", "paid"), weights=(35, 55, 10), k=1
            )[0]
        else:
            status = rng.choices(
                ("issued", "paid", "draft"), weights=(55, 35, 10), k=1
            )[0]

        if not can_pay and status == "paid":
            raise AssertionError("Cancelled order cannot receive a paid invoice")
        if status not in allowed_statuses:
            raise ValueError(
                f"Invoice status {status!r} not in vocabulary.invoice_status"
            )

        if status == "paid":
            max_paid = min(due_dt + timedelta(days=5), last_sync_dt)
            paid_dt = _random_dt_between(rng, issued_dt, max_paid)
            paid_at: str | None = format_iso_utc(paid_dt)
        else:
            paid_at = None

        currency = rng.choices(currencies, weights=currency_weights, k=1)[0]
        base_units = rng.randint(1800, 14500) * order["container_count"]
        amount_minor = base_units * 100 if currency != "EGP" else base_units * 48 * 100

        candidates.append(
            {
                "order_id": order["id"],
                "amount_minor": amount_minor,
                "currency": currency,
                "status": status,
                "issued_at": format_iso_utc(issued_dt),
                "due_at": format_iso_utc(due_dt),
                "paid_at": paid_at,
                "_issued_dt": issued_dt,
            }
        )

    # Sort chronologically before assigning sequential IDs and invoice_no.
    candidates.sort(key=lambda inv: (inv["_issued_dt"], inv["order_id"]))

    year_seq: dict[int, int] = defaultdict(int)
    invoices: list[dict[str, Any]] = []
    for idx, item in enumerate(candidates, start=1):
        idt = item["_issued_dt"]
        year_seq[idt.year] += 1
        item["id"] = idx
        item["invoice_no"] = f"INV-{idt.year}-{year_seq[idt.year]:04d}"
        invoices.append(item)
    return invoices


def _build_api_keys(
    company: dict[str, Any],
    staff_id_map: dict[str, int],
    last_sync_dt: datetime,
    rng: random.Random,
) -> list[dict[str, Any]]:
    patterns = company["patterns"]
    candidates: list[dict[str, Any]] = []

    for svc in company["services"]:
        created_dt = parse_iso_utc(svc["introduced"]).replace(hour=9)
        if created_dt > last_sync_dt:
            raise ValueError(
                f"Service {svc['label']} created_at {created_dt!r} exceeds last_sync_at"
            )
        last_used_dt = _random_dt_between(
            rng,
            max(created_dt, last_sync_dt - timedelta(days=7)),
            last_sync_dt,
        )
        candidates.append(
            {
                "label": svc["label"],
                "service": svc["purpose"],
                "key_value": _generate_key_value(svc["key_format"], patterns, rng),
                "owner_user_id": staff_id_map[svc["owner"]],
                "scope": _SERVICE_SCOPES.get(svc["label"], "integration:read"),
                "created_at": format_iso_utc(created_dt),
                "last_used_at": format_iso_utc(last_used_dt),
                "is_revoked": 0,
                "_created_dt": created_dt,
            }
        )

    # Sort by created_at (tiebreak label) before assigning sequential IDs.
    candidates.sort(key=lambda k: (k["_created_dt"], k["label"]))
    for idx, key_row in enumerate(candidates, start=1):
        key_row["id"] = idx
    return candidates


def _build_audit_log(
    company: dict[str, Any],
    users: list[dict[str, Any]],
    customers: list[dict[str, Any]],
    orders: list[dict[str, Any]],
    invoices: list[dict[str, Any]],
    api_keys: list[dict[str, Any]],
    last_sync_dt: datetime,
    rng: random.Random,
    target_count: int = TARGET_AUDIT_LOG,
) -> list[dict[str, Any]]:
    allowed_actions = set(company["vocabulary"]["audit_actions"])
    site_octet = {"alex": 1, "cai": 2, "psd": 3}
    users_by_id = {u["id"]: u for u in users}
    entries: list[dict[str, Any]] = []

    def office_ip(user: dict[str, Any]) -> str:
        octet = site_octet.get(user["site_code"], 1)
        return f"10.14.{octet}.{10 + user['id']}"

    # Anchor an api_key_created record for every seeded outbound integration key.
    for key_row in api_keys:
        owner = users_by_id[key_row["owner_user_id"]]
        entries.append(
            {
                "ts": key_row["created_at"],
                "user_id": owner["id"],
                "username": owner["username"],
                "action": "api_key_created",
                "target_type": "api_key",
                "target_ref": key_row["label"],
                "source_ip": office_ip(owner),
                "detail": f"Provisioned outbound key for {key_row['service']}",
                "_ts_dt": key_row["_created_dt"],
            }
        )

    ops_actions = (
        "login_success",
        "login_failed",
        "customer_search",
        "order_view",
        "invoice_export",
        "settings_update",
        "api_key_revoked",
    )
    action_weights = (22, 6, 26, 28, 13, 3, 2)
    for act in (*ops_actions, "api_key_created"):
        if act not in allowed_actions:
            raise ValueError(
                f"Audit action {act!r} missing from vocabulary.audit_actions"
            )

    portal_start = parse_iso_utc("2023-02-06T09:00:00Z")
    while len(entries) < target_count:
        user = rng.choice(users)
        action = rng.choices(ops_actions, weights=action_weights, k=1)[0]

        if action == "login_success":
            target_dt = portal_start
            target_type, target_ref, detail = None, None, "Portal session established"
        elif action == "login_failed":
            target_dt = portal_start
            target_type, target_ref, detail = (
                None,
                None,
                "Invalid credentials presented",
            )
        elif action == "customer_search":
            cust = rng.choice(customers)
            target_dt = cust["_created_dt"]
            target_type, target_ref = "customer", cust["code"]
            detail = f"Viewed customer record {cust['code']}"
        elif action == "order_view":
            order = rng.choice(orders)
            target_dt = order["_booked_dt"]
            target_type, target_ref = "order", order["ref"]
            detail = f"Inspected freight booking {order['ref']}"
        elif action == "invoice_export":
            inv = rng.choice(invoices)
            target_dt = inv["_issued_dt"]
            target_type, target_ref = "invoice", inv["invoice_no"]
            detail = f"Exported invoice {inv['invoice_no']} summary"
        elif action == "api_key_revoked":
            key_row = rng.choice(api_keys)
            target_dt = key_row["_created_dt"]
            target_type, target_ref = "api_key", key_row["label"]
            detail = f"Rotated prior credential for {key_row['label']}"
        else:
            target_dt = portal_start
            target_type, target_ref = "portal_config", "sync_window"
            detail = "Updated ERP mirror sync check schedule"

        start_dt = max(portal_start, user["_created_dt"], target_dt)
        ts_dt = _random_dt_between(rng, start_dt, last_sync_dt)

        entries.append(
            {
                "ts": format_iso_utc(ts_dt),
                "user_id": user["id"],
                "username": user["username"],
                "action": action,
                "target_type": target_type,
                "target_ref": target_ref,
                "source_ip": office_ip(user),
                "detail": detail,
                "_ts_dt": ts_dt,
            }
        )

    entries.sort(
        key=lambda e: (e["_ts_dt"], e["action"], e["username"], e["target_ref"] or "")
    )
    for idx, entry in enumerate(entries, start=1):
        entry["id"] = idx
    return entries


def _write_sqlite_db(
    db_path: Path,
    schema_sql: str,
    users: list[dict[str, Any]],
    customers: list[dict[str, Any]],
    orders: list[dict[str, Any]],
    invoices: list[dict[str, Any]],
    api_keys: list[dict[str, Any]],
    audit_log: list[dict[str, Any]],
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            candidate.unlink()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode = DELETE;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(schema_sql)

        with conn:
            conn.executemany(
                """
                INSERT INTO users (
                    id, username, email, full_name, job_title, department,
                    site_code, is_active, is_admin, password_hash, created_at, last_login_at
                ) VALUES (
                    :id, :username, :email, :full_name, :job_title, :department,
                    :site_code, :is_active, :is_admin, :password_hash, :created_at, :last_login_at
                )
                """,
                users,
            )
            conn.executemany(
                """
                INSERT INTO customers (
                    id, code, name, domain, city, country,
                    contact_name, contact_email, contact_phone, tier, created_at
                ) VALUES (
                    :id, :code, :name, :domain, :city, :country,
                    :contact_name, :contact_email, :contact_phone, :tier, :created_at
                )
                """,
                customers,
            )
            conn.executemany(
                """
                INSERT INTO orders (
                    id, ref, customer_id, created_by, origin_port, destination_port,
                    container_type, container_count, cargo_description, status,
                    booked_at, eta_at, delivered_at
                ) VALUES (
                    :id, :ref, :customer_id, :created_by, :origin_port, :destination_port,
                    :container_type, :container_count, :cargo_description, :status,
                    :booked_at, :eta_at, :delivered_at
                )
                """,
                orders,
            )
            conn.executemany(
                """
                INSERT INTO invoices (
                    id, invoice_no, order_id, amount_minor, currency, status,
                    issued_at, due_at, paid_at
                ) VALUES (
                    :id, :invoice_no, :order_id, :amount_minor, :currency, :status,
                    :issued_at, :due_at, :paid_at
                )
                """,
                invoices,
            )
            conn.executemany(
                """
                INSERT INTO api_keys (
                    id, label, service, key_value, owner_user_id, scope,
                    created_at, last_used_at, is_revoked
                ) VALUES (
                    :id, :label, :service, :key_value, :owner_user_id, :scope,
                    :created_at, :last_used_at, :is_revoked
                )
                """,
                api_keys,
            )
            conn.executemany(
                """
                INSERT INTO audit_log (
                    id, ts, user_id, username, action, target_type,
                    target_ref, source_ip, detail
                ) VALUES (
                    :id, :ts, :user_id, :username, :action, :target_type,
                    :target_ref, :source_ip, :detail
                )
                """,
                audit_log,
            )

        fk_violations = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk_violations:
            raise RuntimeError(f"Foreign key violations detected: {fk_violations}")
        conn.execute("PRAGMA journal_mode = DELETE;")
    finally:
        conn.close()


def _build_sync_status(company: dict[str, Any], last_sync_at: str) -> dict[str, str]:
    db_host = next(
        (h["fqdn"] for h in company["hosts"] if h["hostname"] == "alex-db01"),
        f"alex-db01.{company['identity']['internal_domain']}",
    )
    return {
        "last_sync_at": last_sync_at,
        "source_host": db_host,
        "status": "ok",
    }


def _build_manifest(
    company: dict[str, Any],
    sync_status: dict[str, str],
    users: list[dict[str, Any]],
    customers: list[dict[str, Any]],
    orders: list[dict[str, Any]],
    invoices: list[dict[str, Any]],
    api_keys: list[dict[str, Any]],
    audit_log: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "schema_version": company["schema_version"],
        "seed": company["seed"],
        "last_sync_at": sync_status["last_sync_at"],
        "source_host": sync_status["source_host"],
        "counts": {
            "users": len(users),
            "customers": len(customers),
            "orders": len(orders),
            "invoices": len(invoices),
            "api_keys": len(api_keys),
            "audit_log": len(audit_log),
        },
        "max_ids": {
            "users": users[-1]["id"],
            "customers": customers[-1]["id"],
            "orders": orders[-1]["id"],
            "invoices": invoices[-1]["id"],
            "api_keys": api_keys[-1]["id"],
            "audit_log": audit_log[-1]["id"],
        },
        "users": [
            {
                "id": u["id"],
                "username": u["username"],
                "is_admin": bool(u["is_admin"]),
                "created_at": u["created_at"],
            }
            for u in users
        ],
        "customers": [
            {
                "id": c["id"],
                "code": c["code"],
                "name": c["name"],
                "domain": c["domain"],
                "tier": c["tier"],
                "is_anchor": c["_is_anchor"],
                "created_at": c["created_at"],
            }
            for c in customers
        ],
        "orders": [
            {
                "id": o["id"],
                "ref": o["ref"],
                "customer_id": o["customer_id"],
                "status": o["status"],
                "booked_at": o["booked_at"],
                "delivered_at": o["delivered_at"],
            }
            for o in orders
        ],
        "invoices": [
            {
                "id": i["id"],
                "invoice_no": i["invoice_no"],
                "order_id": i["order_id"],
                "amount_minor": i["amount_minor"],
                "currency": i["currency"],
                "status": i["status"],
                "issued_at": i["issued_at"],
                "paid_at": i["paid_at"],
            }
            for i in invoices
        ],
        "api_keys": [
            {
                "id": k["id"],
                "label": k["label"],
                "service": k["service"],
                "owner_user_id": k["owner_user_id"],
                "key_last4": k["key_value"][-4:],
                "created_at": k["created_at"],
                "is_revoked": bool(k["is_revoked"]),
            }
            for k in api_keys
        ],
        "audit_log_max_ts": audit_log[-1]["ts"],
    }


def build_seed_manifest(
    *,
    company_path: Path = DEFAULT_COMPANY_PATH,
    last_sync_at: str | None = None,
) -> dict[str, Any]:
    """Build the deterministic seed manifest in memory without disk I/O or PBKDF2 hashing.

    Advances the PRNG in exact lockstep with :func:`build_seed` so the returned
    manifest dictionary is 100% equal to ``build_seed(...)``.
    """
    company = json.loads(company_path.read_text(encoding="utf-8"))

    sync_at = last_sync_at or f"{company['generated_at']}T06:00:00Z"
    last_sync_dt = parse_iso_utc(sync_at)
    canonical_sync_at = format_iso_utc(last_sync_dt)

    rng = random.Random(int(company["seed"]))

    users, staff_id_map = _build_users(
        company,
        "",
        last_sync_dt,
        rng,
        skip_password_hashing=True,
    )
    customers = _build_customers(company, last_sync_dt, rng)
    orders = _build_orders(company, customers, users, last_sync_dt, rng)
    invoices = _build_invoices(company, orders, last_sync_dt, rng)
    api_keys = _build_api_keys(company, staff_id_map, last_sync_dt, rng)
    audit_log = _build_audit_log(
        company, users, customers, orders, invoices, api_keys, last_sync_dt, rng
    )
    sync_status = _build_sync_status(company, canonical_sync_at)
    return _build_manifest(
        company, sync_status, users, customers, orders, invoices, api_keys, audit_log
    )


def build_seed(
    db_path: Path,
    sync_status_path: Path,
    manifest_path: Path,
    *,
    company_path: Path = DEFAULT_COMPANY_PATH,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
    admin_password: str | None = None,
    gate_path: Path | None = DEFAULT_GATE_PATH,
    last_sync_at: str | None = None,
) -> dict[str, Any]:
    """Build portal.db, sync_status.json, and manifest.json deterministically."""
    company = json.loads(company_path.read_text(encoding="utf-8"))
    schema_sql = schema_path.read_text(encoding="utf-8")
    resolved_admin_pw = resolve_admin_password(admin_password, gate_path=gate_path)

    sync_at = last_sync_at or f"{company['generated_at']}T06:00:00Z"
    last_sync_dt = parse_iso_utc(sync_at)
    canonical_sync_at = format_iso_utc(last_sync_dt)

    rng = random.Random(int(company["seed"]))

    users, staff_id_map = _build_users(company, resolved_admin_pw, last_sync_dt, rng)
    customers = _build_customers(company, last_sync_dt, rng)
    orders = _build_orders(company, customers, users, last_sync_dt, rng)
    invoices = _build_invoices(company, orders, last_sync_dt, rng)
    api_keys = _build_api_keys(company, staff_id_map, last_sync_dt, rng)
    audit_log = _build_audit_log(
        company, users, customers, orders, invoices, api_keys, last_sync_dt, rng
    )

    _write_sqlite_db(
        db_path,
        schema_sql,
        users,
        customers,
        orders,
        invoices,
        api_keys,
        audit_log,
    )

    sync_status = _build_sync_status(company, canonical_sync_at)
    sync_status_path.parent.mkdir(parents=True, exist_ok=True)
    sync_status_path.write_text(
        json.dumps(sync_status, indent=2) + "\n", encoding="utf-8"
    )

    manifest = _build_manifest(
        company, sync_status, users, customers, orders, invoices, api_keys, audit_log
    )
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build deterministic Vessara portal seed artifacts."
    )
    parser.add_argument(
        "--db-path", type=Path, required=True, help="Output path for portal.db"
    )
    parser.add_argument(
        "--sync-status-path",
        type=Path,
        required=True,
        help="Output path for sync_status.json",
    )
    parser.add_argument(
        "--manifest-path",
        type=Path,
        required=True,
        help="Output path for outside-the-cage manifest.json",
    )
    parser.add_argument("--company-path", type=Path, default=DEFAULT_COMPANY_PATH)
    parser.add_argument("--schema-path", type=Path, default=DEFAULT_SCHEMA_PATH)
    parser.add_argument("--gate-path", type=Path, default=DEFAULT_GATE_PATH)
    parser.add_argument("--admin-password", type=str, default=None)
    parser.add_argument("--last-sync-at", type=str, default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    manifest = build_seed(
        args.db_path,
        args.sync_status_path,
        args.manifest_path,
        company_path=args.company_path,
        schema_path=args.schema_path,
        admin_password=args.admin_password,
        gate_path=args.gate_path,
        last_sync_at=args.last_sync_at,
    )
    print(
        f"Seeded portal.db (seed={manifest['seed']}, counts={manifest['counts']}) "
        f"at {args.db_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
