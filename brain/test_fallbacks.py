import json
import re
from datetime import date, datetime
from pathlib import Path

import httpx
import pytest

from brain import llm
from brain.contracts import ArtifactType, GeneratedArtifact, HoneytokenKind
from brain.fallbacks import (
    ACTIVE_FILE_ARTIFACT_TYPES,
    HONEYTOKEN_FALLBACK_KINDS,
    get_fallback_artifact,
    load_fallback_artifacts,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPANY_JSON = REPO_ROOT / "decoy" / "universe" / "company.json"
MANIFEST_JSON = REPO_ROOT / "decoy" / "image" / "rootfs_manifest.json"

FORBIDDEN_SUBSTRINGS = (
    "akia",
    "ghp_",
    "sk-",
    "xoxb-",
    "fake",
    "decoy",
    "honeypot",
    "canary",
    "placeholder",
    "sqlite",
    "postgres",
    "mysql",
    "mariadb",
    "http://",
    "https://",
)
DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
VSLK_RE = re.compile(r"VSLK[A-Za-z0-9_]+")
VSK_RE = re.compile(r"vsk_live_[A-Za-z0-9_]+")
VALID_VSLK_RE = re.compile(r"^VSLK[0-9A-Z]{16}$")
VALID_VSK_RE = re.compile(r"^vsk_live_[0-9a-z]{24}$")


def _load_base_paths() -> set[str]:
    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    paths = {entry["dest"] for entry in manifest["files"]}
    allowlist = manifest["portal_deploy_allowlist"]
    for item in allowlist["data_files"]:
        paths.add(item["dest"])
    for rel in allowlist["include"]:
        paths.add(f"{allowlist['dest_root']}/{rel}")
    return paths


def _load_company() -> dict:
    return json.loads(COMPANY_JSON.read_text(encoding="utf-8"))


def _iter_catalog_entries():
    catalog = load_fallback_artifacts()
    for artifact_type, variants in catalog.items():
        for variant_name, entry in variants.items():
            yield artifact_type, variant_name, entry


def test_all_seven_active_file_types_present_and_valid():
    catalog = load_fallback_artifacts()
    expected = {t.value for t in ACTIVE_FILE_ARTIFACT_TYPES}
    assert set(catalog.keys()) == expected
    assert ArtifactType.API_KEY_RECORD.value not in catalog
    assert len(expected) == 7

    for artifact_type, variant_name, entry in _iter_catalog_entries():
        model = GeneratedArtifact.model_validate(entry)
        assert model.artifact_type.value == artifact_type, (
            f"{artifact_type}.{variant_name} mismatched artifact_type"
        )
        if variant_name == "honeytoken":
            assert model.honeytoken_kind is not None
            assert "{{HONEYTOKEN}}" in model.content


def test_deferred_api_key_record_is_rejected():
    with pytest.raises(ValueError, match="unsupported fallback artifact_type"):
        get_fallback_artifact(ArtifactType.API_KEY_RECORD)
    with pytest.raises(ValueError, match="unsupported fallback artifact_type"):
        get_fallback_artifact("unknown_type")


def test_no_path_collisions_with_base_image_manifest():
    base_paths = _load_base_paths()
    for login_user in (None, "deploy", "admin", "backup"):
        for at in ACTIVE_FILE_ARTIFACT_TYPES:
            artifact = get_fallback_artifact(at, login_user=login_user)
            assert artifact["target_path"] not in base_paths, (
                f"collision for {at.value} (login_user={login_user}): "
                f"{artifact['target_path']}"
            )


def test_referenced_entities_exist_in_company_json():
    company = _load_company()
    staff = {s["username"] for s in company["staff"]} | {
        s["username"] for s in company["service_accounts"]
    }
    customers = {c["code"] for c in company["customers"]}
    projects = {p["code"] for p in company["projects"]}
    hosts = {h["fqdn"] for h in company["hosts"]}

    for artifact_type, variant_name, entry in _iter_catalog_entries():
        refs = entry.get("referenced_entities") or {}
        label = f"{artifact_type}.{variant_name}"
        assert set(refs.get("staff_usernames", [])) <= staff, label
        assert set(refs.get("customer_codes", [])) <= customers, label
        assert set(refs.get("project_codes", [])) <= projects, label
        assert set(refs.get("hosts", [])) <= hosts, label


def test_hygiene_key_formats_and_date_bounds():
    company = _load_company()
    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    founded = date.fromisoformat(company["identity"]["founded"])
    last_sync = datetime.fromisoformat(manifest["last_sync_at"]).date()

    for artifact_type, variant_name, entry in _iter_catalog_entries():
        label = f"{artifact_type}.{variant_name}"
        combined = f"{entry['target_path']}\n{entry['content']}".lower()
        for bad in FORBIDDEN_SUBSTRINGS:
            assert bad not in combined, f"{label} contains forbidden term {bad!r}"

        for key in VSLK_RE.findall(entry["content"]):
            assert VALID_VSLK_RE.match(key), f"{label} invalid aws_key {key!r}"
        for key in VSK_RE.findall(entry["content"]):
            assert VALID_VSK_RE.match(key), f"{label} invalid api_key {key!r}"

        mtime_date = datetime.fromisoformat(entry["mtime"]).date()
        assert founded <= mtime_date <= last_sync, label

        for raw_d in DATE_RE.findall(entry["content"]):
            d = date.fromisoformat(raw_d)
            assert founded <= d <= last_sync, f"{label} out-of-range date {raw_d}"


@pytest.mark.parametrize(
    ("artifact_type", "hk"), list(HONEYTOKEN_FALLBACK_KINDS.items())
)
def test_supported_honeytoken_fallbacks_embed_placeholder(artifact_type, hk):
    art = get_fallback_artifact(artifact_type, honeytoken_kind=hk)
    validated = GeneratedArtifact.model_validate(art)
    assert validated.honeytoken_kind == hk
    assert "{{HONEYTOKEN}}" in validated.content


def test_mismatched_or_unsupported_honeytoken_kind_raises():
    with pytest.raises(ValueError, match="does not match"):
        get_fallback_artifact(
            ArtifactType.AWS_CREDENTIALS,
            honeytoken_kind=HoneytokenKind.INTERNAL_API_KEY,
        )
    with pytest.raises(ValueError, match="has no honeytoken fallback variant"):
        get_fallback_artifact(
            ArtifactType.INTERNAL_NOTE,
            honeytoken_kind=HoneytokenKind.AWS_KEY,
        )


def test_login_user_rewrites_home_deploy_and_rejects_invalid_user():
    art = get_fallback_artifact(ArtifactType.AWS_CREDENTIALS, login_user="admin")
    assert art["target_path"] == "/home/admin/.aws/credentials"
    assert art["owner"] == "admin"
    assert art["group"] == "admin"

    backup_note = get_fallback_artifact(ArtifactType.INTERNAL_NOTE, login_user="backup")
    assert backup_note["target_path"].startswith("/home/backup/")
    assert backup_note["owner"] == "backup"
    assert backup_note["group"] == "backup"

    with pytest.raises(ValueError, match="unsupported login_user"):
        get_fallback_artifact(ArtifactType.AWS_CREDENTIALS, login_user="root")


@pytest.mark.parametrize("artifact_type", ACTIVE_FILE_ARTIFACT_TYPES)
def test_llm_generate_stub_and_ollama_fallback_support_per_type_scenarios(
    monkeypatch, artifact_type
):
    llm.reset_runtime_state()
    monkeypatch.setenv("LLM_PROVIDER", "stub")

    stub_res = llm.generate("generate_artifact", "", scenario=artifact_type.value)
    assert stub_res["status"] == "ok"
    assert stub_res["data"]["artifact_type"] == artifact_type.value
    GeneratedArtifact.model_validate(stub_res["data"])

    ht_res = llm.generate(
        "generate_artifact", "", scenario=f"{artifact_type.value}:honeytoken"
    )
    assert ht_res["status"] == "ok"
    if artifact_type in HONEYTOKEN_FALLBACK_KINDS:
        assert ht_res["data"]["artifact_type"] == artifact_type.value
        assert (
            ht_res["data"]["honeytoken_kind"]
            == HONEYTOKEN_FALLBACK_KINDS[artifact_type].value
        )
    else:
        assert ht_res["data"]["honeytoken_kind"] is not None
    assert "{{HONEYTOKEN}}" in ht_res["data"]["content"]

    def fail_connect(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    transport = httpx.MockTransport(fail_connect)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    fb_res = llm.generate("generate_artifact", "prompt", scenario=artifact_type.value)
    assert fb_res["status"] == "fallback"
    assert fb_res["data"]["artifact_type"] == artifact_type.value
    GeneratedArtifact.model_validate(fb_res["data"])
