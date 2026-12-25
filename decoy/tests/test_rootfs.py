"""Validation tests for golden-base baseline rootfs artifacts and install manifest."""

from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPANY_PATH = REPO_ROOT / "decoy" / "universe" / "company.json"
MANIFEST_PATH = REPO_ROOT / "decoy" / "image" / "rootfs_manifest.json"
ROOTFS_DIR = REPO_ROOT / "decoy" / "image" / "rootfs"
APP_DIR = REPO_ROOT / "decoy" / "app"

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SAFE_MODE_RE = re.compile(r"^0[0-7]{3}$")
FORBIDDEN_TERMS_RE = re.compile(
    r"sqlite3?|honeypot|decoy|\bfake\b|canary|placeholder|AKIA|ghp_|sk-|xoxb-",
    re.IGNORECASE,
)
EXTERNAL_URL_RE = re.compile(r"(?:https?|ftp)://", re.IGNORECASE)
REAL_ENTITY_RE = re.compile(
    r"\b(?:maersk|msc|dhl|fedex|ups|hapag|cma-cgm|amazon|google|microsoft|"
    r"github|cloudflare|example\.com)\b",
    re.IGNORECASE,
)
ARABIC_TRANSLIT_RE = re.compile(
    r"\b(?:yalla|habibi|inshallah|mashallah|tamam|khalas|shukran|wallahi|"
    r"basha|ahlan|ya3ni)\b",
    re.IGNORECASE,
)
CRED_LEAK_RE = re.compile(r"admin123|deploy2024|pbkdf2:sha256", re.IGNORECASE)

CUSTOMER_CODE_RE = re.compile(r"\bCUS-\d{4}\b")
PROJECT_CODE_RE = re.compile(r"\bVSP-\d{4}-\d{2}\b")
INTERNAL_FQDN_RE = re.compile(r"\b[a-z0-9-]+\.corp\.vessara\.com\b")
VESSARA_EMAIL_RE = re.compile(r"\b[a-z0-9._-]+@vessara\.com\b")
SSH_USER_DIRECTIVE_RE = re.compile(r"^\s*User\s+([a-z_][a-z0-9_-]*)\s*$", re.MULTILINE)
USER_AT_INTERNAL_RE = re.compile(
    r"\b([a-z_][a-z0-9_-]*)@[a-z0-9-]+\.corp\.vessara\.com\b"
)
ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")

ALLOWED_ROOTS = ("/home/", "/opt/")
VALID_CONTAINER_ACCOUNTS = frozenset(
    {
        "deploy",
        "admin",
        "backup",
        "mfahmy",
        "yadel",
        "hsherif",
        "knabil",
        "alotfy",
        "portal",
        "root",
    }
)


@pytest.fixture(scope="module")
def company() -> dict:
    return json.loads(COMPANY_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def test_manifest_files_exist_and_cover_entire_rootfs(
    manifest: dict, company: dict
) -> None:
    entries = manifest["files"]
    assert len(entries) >= 10

    last_sync_at = manifest["last_sync_at"]
    assert ISO_UTC_RE.match(last_sync_at)
    founded_at = f"{company['identity']['founded']}T00:00:00Z"

    seen_dests: set[str] = set()
    manifest_srcs: set[Path] = set()

    for entry in entries:
        src_path = REPO_ROOT / entry["src"]
        assert src_path.is_file(), f"Missing baseline file: {entry['src']}"
        assert src_path.resolve().is_relative_to(ROOTFS_DIR.resolve())
        manifest_srcs.add(src_path.resolve())

        dest = entry["dest"]
        assert dest.startswith("/"), f"dest must be absolute: {dest}"
        assert "\x00" not in dest
        assert ".." not in dest.split("/")
        assert posixpath.normpath(dest) == dest, f"dest not normalized: {dest}"
        assert dest.startswith(ALLOWED_ROOTS), f"dest outside allowed roots: {dest}"
        assert dest not in seen_dests, f"duplicate dest: {dest}"
        seen_dests.add(dest)

        # Must never clobber controller/seeder/edge-managed paths.
        assert not dest.endswith("/authorized_keys")
        assert dest not in (
            "/opt/portal/data/portal.db",
            "/opt/portal/data/sync_status.json",
            "/opt/portal/.env",
        )

        assert entry["owner"] in VALID_CONTAINER_ACCOUNTS
        assert entry["group"] in VALID_CONTAINER_ACCOUNTS

        mode = entry["mode"]
        assert SAFE_MODE_RE.match(mode), f"Unsafe or malformed mode {mode!r} on {dest}"
        assert (int(mode, 8) & 0o7000) == 0, f"Special bits forbidden in mode {mode!r}"

        mtime = entry["mtime"]
        assert ISO_UTC_RE.match(mtime), f"Non-UTC mtime {mtime!r} on {dest}"
        assert founded_at <= mtime <= last_sync_at, (
            f"mtime {mtime} outside [{founded_at}, {last_sync_at}] for {dest}"
        )

    # Every file checked into decoy/image/rootfs/ must be declared in rootfs_manifest.json.
    actual_rootfs_files = {p.resolve() for p in ROOTFS_DIR.rglob("*") if p.is_file()}
    assert actual_rootfs_files == manifest_srcs


def test_portal_deploy_allowlist_and_debian_backup_prereq(manifest: dict) -> None:
    allowlist = manifest["portal_deploy_allowlist"]
    assert allowlist["dest_root"] == "/opt/portal"
    assert allowlist["owner"] == "portal"
    assert allowlist["group"] == "portal"

    included = set(allowlist["include"])
    excluded = set(allowlist["exclude"])
    assert {"observables.py", "routes.md", "__pycache__"}.issubset(excluded)
    assert included.isdisjoint(excluded)

    for rel in included:
        assert (APP_DIR / rel).is_file(), f"Missing allowlisted app file: {rel}"

    # Verify every runtime file under decoy/app/ (excluding excluded names) is allowlisted.
    actual_runtime_files = {
        p.relative_to(APP_DIR).as_posix()
        for p in APP_DIR.rglob("*")
        if p.is_file()
        and "__pycache__" not in p.parts
        and p.name not in ("observables.py", "routes.md")
    }
    assert actual_runtime_files == included

    prereq_text = "\n".join(manifest.get("prerequisites", []))
    expected_backup_cmd = (
        "install -d -m 0750 -o backup -g backup /home/backup "
        "&& cp -a /etc/skel/. /home/backup/ "
        "&& chown -R backup:backup /home/backup "
        "&& usermod -d /home/backup -s /bin/bash backup"
    )
    assert expected_backup_cmd in prereq_text
    assert "usermod -d /home/backup -m" not in prereq_text
    assert "authorized_keys" in prereq_text


def test_baseline_content_hygiene_and_company_consistency(
    manifest: dict, company: dict
) -> None:
    valid_customers = {c["code"]: c["since"] for c in company["customers"]}
    valid_projects = {p["code"]: p["started"] for p in company["projects"]}
    valid_hosts = {h["fqdn"]: h["since"] for h in company["hosts"]}
    valid_emails = {s["email"] for s in company["staff"]} | {
        f"admin@{company['identity']['domain']}"
    }
    valid_users = {s["username"]: s["started"] for s in company["staff"]}
    for acct in company["service_accounts"]:
        valid_users[acct["username"]] = acct["created"]

    last_sync_date = manifest["last_sync_at"][:10]

    for entry in manifest["files"]:
        src_path = REPO_ROOT / entry["src"]
        content = src_path.read_text(encoding="utf-8")
        file_mtime_date = entry["mtime"][:10]

        assert content.isascii(), f"Non-ASCII content in {entry['src']}"
        assert not ARABIC_TRANSLIT_RE.search(content), (
            f"Non-English transliteration found in {entry['src']}"
        )
        assert not FORBIDDEN_TERMS_RE.search(content), (
            f"Forbidden term found in {entry['src']}"
        )
        assert not EXTERNAL_URL_RE.search(content), (
            f"External URL found in {entry['src']}"
        )
        assert not REAL_ENTITY_RE.search(content), (
            f"Real org/carrier/domain found in {entry['src']}"
        )
        assert not CRED_LEAK_RE.search(content), (
            f"Credential or hash leak found in {entry['src']}"
        )

        # Owner account must exist at or before the file's mtime.
        if entry["owner"] in valid_users:
            assert valid_users[entry["owner"]] <= file_mtime_date

        # Every referenced customer code must exist in company.json and predate mtime.
        for code in CUSTOMER_CODE_RE.findall(content):
            assert code in valid_customers, f"Unknown customer {code} in {entry['src']}"
            assert valid_customers[code] <= file_mtime_date

        # Every referenced project code must exist in company.json and predate mtime.
        for proj in PROJECT_CODE_RE.findall(content):
            assert proj in valid_projects, f"Unknown project {proj} in {entry['src']}"
            assert valid_projects[proj] <= file_mtime_date

        # Every referenced internal FQDN must exist in company.json and predate mtime.
        for fqdn in INTERNAL_FQDN_RE.findall(content):
            assert fqdn in valid_hosts, f"Unknown host {fqdn} in {entry['src']}"
            assert valid_hosts[fqdn] <= file_mtime_date

        # Every referenced @vessara.com email must exist in company.json.
        for email in VESSARA_EMAIL_RE.findall(content):
            assert email in valid_emails, f"Unknown email {email} in {entry['src']}"

        # Every SSH User directive or user@internal-host must reference a valid account.
        for uname in SSH_USER_DIRECTIVE_RE.findall(
            content
        ) + USER_AT_INTERNAL_RE.findall(content):
            assert uname in valid_users, f"Unknown username {uname} in {entry['src']}"
            assert valid_users[uname] <= file_mtime_date

        # No inline ISO date in the file may exceed the file's mtime or last_sync_at.
        for found_date in ISO_DATE_RE.findall(content):
            assert found_date <= file_mtime_date, (
                f"Date {found_date} exceeds mtime {file_mtime_date} in {entry['src']}"
            )
            assert found_date <= last_sync_date
