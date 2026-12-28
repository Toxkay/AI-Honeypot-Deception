import json
import re
from datetime import datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from brain import llm_stub
from brain.contracts import (
    ActionMessage,
    ArtifactType,
    AttackerProfile,
    GeneratedArtifact,
    ProfileMessage,
    ProposedAction,
    SocSummary,
    UnlabelledReasoning,
)
from brain.llm_stub import TASKS, generate


@pytest.mark.parametrize("task", TASKS)
def test_every_task_returns_ok(task):
    result = generate(task, "test")
    assert result["status"] == "ok"
    assert result["data"] is not None


def test_scenario_is_used():
    result = generate("profile_update", "test", "recon")
    assert result["data"]["goal"] == "reconnaissance"
    assert result["data"]["events_seen"] == 5


def test_unknown_scenario_falls_back_to_default():
    result = generate("profile_update", "test", "does_not_exist")
    assert result["status"] == "ok"
    assert result["data"]["goal"] == "credential_hunting"


def test_unknown_task_gives_error_not_exception():
    result = generate("not_a_task")
    assert result["status"] == "error"
    assert result["data"] is None


def test_profile_fixtures_match_the_contract():
    for scenario in ["default", "recon"]:
        data = generate("profile_update", "test", scenario)["data"]
        AttackerProfile.model_validate(data)


def test_action_fixtures_match_the_contract():
    for scenario in ["default", "honeytoken", "flag"]:
        data = generate("propose_action", "test", scenario)["data"]
        ProposedAction.model_validate(data)


def test_artifact_fixtures_match_the_contract():
    for scenario in ["default", "honeytoken"]:
        data = generate("generate_artifact", "test", scenario)["data"]
        GeneratedArtifact.model_validate(data)


def test_unlabelled_and_soc_summary_fixtures_and_validators():
    unlabelled = generate("reason_unlabelled", "test")["data"]
    UnlabelledReasoning.model_validate(unlabelled)
    UnlabelledReasoning(
        technique_id="T1552.001", goal_hint="credential_hunting", confidence=0.8
    )
    UnlabelledReasoning(technique_id=None, goal_hint="unknown", confidence=0.0)
    with pytest.raises(ValidationError):
        UnlabelledReasoning(
            technique_id="not-a-mitre-id", goal_hint="unknown", confidence=0.5
        )
    with pytest.raises(ValidationError):
        UnlabelledReasoning(technique_id="T1083", goal_hint="unknown", confidence=1.5)

    summary = generate("soc_summary", "test")["data"]
    SocSummary.model_validate(summary)
    with pytest.raises(ValidationError):
        SocSummary(headline="", goal="unknown", key_events=[], severity="low")
    with pytest.raises(ValidationError):
        SocSummary(
            headline="Too many events",
            goal="unknown",
            key_events=[f"e{i}" for i in range(16)],
            severity="low",
        )
    with pytest.raises(ValidationError):
        SocSummary.model_validate({**summary, "extra_field": "nope"})


def test_profile_rejects_confidence_above_one():
    data = generate("profile_update")["data"]
    data["confidence"] = 1.5
    with pytest.raises(ValidationError):
        AttackerProfile.model_validate(data)


def test_profile_rejects_unknown_field():
    data = generate("profile_update")["data"]
    data["sesion_id"] = "typo"
    with pytest.raises(ValidationError):
        AttackerProfile.model_validate(data)


def test_action_rejects_action_not_in_the_list():
    with pytest.raises(ValidationError):
        ProposedAction(action="delete_everything", rationale="no")


def test_flag_for_soc_needs_a_severity():
    with pytest.raises(ValidationError):
        ProposedAction(action="flag_for_soc", rationale="alert")


def test_severity_not_allowed_on_other_actions():
    with pytest.raises(ValidationError):
        ProposedAction(
            action="add_file",
            artifact_type=ArtifactType.INTERNAL_NOTE,
            rationale="x",
            severity="high",
        )


def test_non_flag_action_needs_artifact_type():
    with pytest.raises(ValidationError):
        ProposedAction(action="add_file", rationale="missing artifact type")


def test_flag_for_soc_rejects_artifact_type():
    with pytest.raises(ValidationError):
        ProposedAction(
            action="flag_for_soc",
            severity="high",
            artifact_type=ArtifactType.INTERNAL_NOTE,
            rationale="should reject artifact_type",
        )


def test_plant_honeytoken_rejects_non_credential_artifact_types():
    with pytest.raises(ValidationError):
        ProposedAction(
            action="plant_honeytoken",
            artifact_type=ArtifactType.INTERNAL_NOTE,
            rationale="cannot plant token in internal_note",
        )
    with pytest.raises(ValidationError):
        ProposedAction(
            action="add_file",
            artifact_type=ArtifactType.INTERNAL_NOTE,
            rationale="   ",
        )
    with pytest.raises(ValidationError):
        ProposedAction(
            action="add_file",
            artifact_type=ArtifactType.INTERNAL_NOTE,
            rationale="bad\nrationale",
        )


def test_generated_artifact_rejects_bad_paths_and_modes():
    base = generate("generate_artifact")["data"]
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate({**base, "target_path": "/etc/passwd"})
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate(
            {**base, "target_path": "/home/deploy/../etc/passwd"}
        )
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate(
            {**base, "target_path": "/home/deploy/bad\npath.txt"}
        )
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate(
            {**base, "target_path": "/home/deploy/bad\x00path.txt"}
        )
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate(
            {**base, "target_path": "/home/deploy/.ssh/authorized_keys"}
        )
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate({**base, "content": ""})
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate({**base, "content": "abc\x00def"})
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate({**base, "mode": "4755"})
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate({**base, "owner": "nobody"})


def test_generated_artifact_honeytoken_placeholder_rules():
    base = generate("generate_artifact")["data"]
    # honeytoken_kind set without placeholder -> rejected
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate({**base, "honeytoken_kind": "aws_key"})
    # stray placeholder when honeytoken_kind is None -> rejected (prevents tell)
    with pytest.raises(ValidationError):
        GeneratedArtifact.model_validate(
            {**base, "content": "AWS_ACCESS_KEY_ID={{HONEYTOKEN}}\n"}
        )
    # ssh_key and callback_url kinds are valid when placeholder is present
    for kind in ("ssh_key", "callback_url"):
        art = GeneratedArtifact.model_validate(
            {
                **base,
                "honeytoken_kind": kind,
                "content": "TOKEN={{HONEYTOKEN}}\n",
            }
        )
        assert art.honeytoken_kind.value == kind


def test_profile_and_summary_reject_empty_or_control_char_text():
    profile = generate("profile_update")["data"]
    with pytest.raises(ValidationError):
        AttackerProfile.model_validate({**profile, "environment": ""})
    with pytest.raises(ValidationError):
        AttackerProfile.model_validate({**profile, "environment": "linux\nserver"})

    summary = generate("soc_summary")["data"]
    with pytest.raises(ValidationError):
        SocSummary.model_validate({**summary, "headline": "bad\nheadline"})
    with pytest.raises(ValidationError):
        SocSummary.model_validate({**summary, "key_events": ["ok", "bad\x00event"]})


def test_messages_carry_session_identity_and_time():
    profile = generate("profile_update")["data"]
    msg = ProfileMessage(session_id="s1", identity_id="i1", profile=profile)
    assert msg.ts.tzinfo is not None
    proposal = generate("propose_action", "t", "flag")["data"]
    ActionMessage(session_id="s1", identity_id="i1", proposal=proposal)


def test_message_rejects_missing_session_id():
    profile = generate("profile_update")["data"]
    with pytest.raises(ValidationError):
        ProfileMessage(identity_id="i1", profile=profile)


def test_message_rejects_naive_timestamp():
    profile = generate("profile_update")["data"]
    with pytest.raises(ValidationError):
        ProfileMessage(
            session_id="s1",
            identity_id="i1",
            ts=datetime.fromisoformat("2026-12-14T01:00:00"),
            profile=profile,
        )


COMPANY = Path(__file__).resolve().parents[2] / "decoy" / "universe" / "company.json"


def test_artifact_fixture_follows_the_universe():
    # the Universe (company.json) is the source for names, hosts and key formats
    company = json.loads(COMPANY.read_text())
    content = generate("generate_artifact")["data"]["content"]
    assert re.search(company["patterns"]["aws_key"], content)
    assert company["cloud"]["backup_bucket"] in content
    assert company["cloud"]["region"] in content


def _use_fixtures(monkeypatch, tmp_path, fixtures):
    path = tmp_path / "fixtures.json"
    path.write_text(json.dumps(fixtures))
    monkeypatch.setattr(llm_stub, "FIXTURES_FILE", path)


def test_broken_scenario_falls_back_to_a_valid_default(monkeypatch, tmp_path):
    good = generate("profile_update")["data"]
    bad = {**good, "confidence": 5}
    _use_fixtures(
        monkeypatch, tmp_path, {"profile_update": {"default": good, "bad": bad}}
    )
    result = generate("profile_update", "t", "bad")
    assert result["status"] == "fallback"
    assert result["data"] == good


def test_broken_default_gives_error_not_bad_data(monkeypatch, tmp_path):
    good = generate("profile_update")["data"]
    bad = {**good, "confidence": 5}
    _use_fixtures(monkeypatch, tmp_path, {"profile_update": {"default": bad}})
    result = generate("profile_update")
    assert result["status"] == "error"
    assert result["data"] is None
