import pytest
from pydantic import ValidationError

from brain.contracts import AttackerProfile, ProposedAction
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
    for scenario in ["default", "honeytoken"]:
        data = generate("propose_action", "test", scenario)["data"]
        ProposedAction.model_validate(data)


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
