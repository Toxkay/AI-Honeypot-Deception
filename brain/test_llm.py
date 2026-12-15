import json

import httpx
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


def _mock_transport(monkeypatch, handler):
    transport = httpx.MockTransport(handler)
    orig_post = llm._http_post_json
    monkeypatch.setattr(
        llm,
        "_http_post_json",
        lambda url, payload, **kw: orig_post(
            url, payload, **{**kw, "transport": transport}
        ),
    )


@pytest.mark.parametrize("provider", ["ollama", "api"])
def test_ollama_and_api_providers_return_exact_keys_without_raising(
    monkeypatch, provider
):
    def fail_connect(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    _mock_transport(monkeypatch, fail_connect)
    monkeypatch.setenv("LLM_PROVIDER", provider)
    monkeypatch.delenv("API_KEY", raising=False)
    result = generate("profile_update", "test prompt", AttackerProfile)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["source"] == provider
    assert result["status"] == "error"
    assert result["data"] is None
    assert result["error"] is not None


def test_ollama_provider_success_with_mock_transport(monkeypatch):
    valid_profile = {
        "schema_version": "0.2",
        "actor_type": "human",
        "goal": "credential_hunting",
        "target_keywords": ["aws", ".ssh"],
        "skill_level": "medium",
        "domain": "both",
        "environment": "linux_server",
        "confidence": 0.72,
        "events_seen": 4,
    }
    seen_request = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_request["url"] = str(request.url)
        seen_request["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps(valid_profile)}},
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_URL", "http://ollama.local:11434")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3:8b")

    result = generate("profile_update", "events here", AttackerProfile)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["status"] == "ok"
    assert result["source"] == "ollama"
    assert result["model_id"] == "qwen3:8b"
    assert result["error"] is None
    assert AttackerProfile.model_validate(result["data"])
    assert seen_request["url"] == "http://ollama.local:11434/api/chat"
    assert seen_request["body"]["think"] is False
    assert "format" in seen_request["body"]


def test_ollama_provider_invalid_schema_returns_error(monkeypatch):
    _mock_transport(
        monkeypatch,
        lambda req: httpx.Response(
            200,
            json={"message": {"content": json.dumps({"actor_type": "human"})}},
        ),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    result = generate("profile_update", "events here", AttackerProfile)
    assert result["status"] == "error"
    assert result["data"] is None
    assert result["error"] is not None


def test_ollama_provider_null_message_returns_invalid_json_error(monkeypatch):
    _mock_transport(
        monkeypatch,
        lambda req: httpx.Response(200, json={"message": None}),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    result = generate("profile_update", "events here", AttackerProfile)
    assert result["status"] == "error"
    assert result["data"] is None
    assert "invalid json" in result["error"]


def test_api_provider_success_strips_code_fences(monkeypatch):
    valid_action = {
        "schema_version": "0.2",
        "action": "flag_for_soc",
        "severity": "high",
        "rationale": "Honeytoken used on SSH.",
    }
    fenced = f"```json\n{json.dumps(valid_action)}\n```"
    seen_headers = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.update(request.headers)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": fenced}}]},
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "api")
    monkeypatch.setenv("API_URL", "https://api.example.test/v1/chat/completions")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("API_MODEL", "qwen-plus")

    result = generate("propose_action", "profile here", ProposedAction)
    assert set(result.keys()) == EXPECTED_KEYS
    assert result["status"] == "ok"
    assert result["source"] == "api"
    assert result["model_id"] == "qwen-plus"
    assert result["error"] is None
    assert ProposedAction.model_validate(result["data"])
    assert seen_headers.get("authorization") == "Bearer test-key"


def test_api_provider_http_error_returns_error(monkeypatch):
    _mock_transport(
        monkeypatch,
        lambda req: httpx.Response(503, json={"error": "unavailable"}),
    )
    monkeypatch.setenv("LLM_PROVIDER", "api")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("API_MODEL", "qwen-plus")

    result = generate("propose_action", "profile here", ProposedAction)
    assert result["status"] == "error"
    assert result["data"] is None
    assert "provider_error" in result["error"]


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
