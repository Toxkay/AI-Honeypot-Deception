import pytest
from pydantic import BaseModel, ConfigDict

from brain import llm
from brain.contracts import AttackerProfile, ProposedAction
from brain.llm import generate
from brain.llm_stub import TASKS

EXPECTED_KEYS = {
    "status",
    "data",
    "error",
    "source",
    "model_id",
    "prompt_version",
    "latency_ms",
}


@pytest.mark.parametrize("task", TASKS)
def test_default_provider_is_stub_with_exact_keys(monkeypatch, task):
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    result = generate(task, "test prompt")
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["status"] == "ok"
    assert result["source"] == "stub"
    assert result["model_id"] == "stub"
    assert result["error"] is None
    assert result["data"] is not None
    assert isinstance(result["latency_ms"], float)


def test_explicit_stub_provider_with_schema(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "stub")
    result = generate("profile_update", "test", AttackerProfile)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["status"] == "ok"
    AttackerProfile.model_validate(result["data"])

    action_res = generate("propose_action", "test", ProposedAction, scenario="flag")
    assert action_res["status"] == "ok"
    ProposedAction.model_validate(action_res["data"])


def test_custom_schema_validation_failure_returns_error(monkeypatch):
    class StrictModel(BaseModel):
        model_config = ConfigDict(extra="forbid")
        non_existent_field: str

    monkeypatch.setenv("LLM_PROVIDER", "stub")
    result = generate("profile_update", "test", StrictModel)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["status"] == "error"
    assert result["data"] is None
    assert result["error"] is not None


@pytest.mark.parametrize("provider", ["ollama", "api"])
def test_ollama_and_api_providers_return_exact_keys_without_raising(
    monkeypatch, provider
):
    monkeypatch.setenv("LLM_PROVIDER", provider)
    result = generate("profile_update", "test prompt", AttackerProfile)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["source"] == provider
    assert result["status"] == "error"
    assert result["data"] is None
    assert result["error"] is not None


def test_unknown_provider_returns_error_not_exception(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "bogus_provider")
    result = generate("profile_update", "test", AttackerProfile)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["status"] == "error"
    assert result["data"] is None
    assert "unknown provider" in result["error"]


def test_unknown_task_returns_error_not_exception(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "stub")
    result = generate("not_a_task", "test", None)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["status"] == "error"
    assert result["data"] is None
    assert "unknown task" in result["error"]


def test_unexpected_exception_is_caught_and_never_raises(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setenv("LLM_PROVIDER", "stub")
    monkeypatch.setitem(llm._DISPATCH, "stub", boom)
    result = generate("profile_update", "test", AttackerProfile)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["status"] == "error"
    assert result["data"] is None
    assert "boom" in result["error"]
