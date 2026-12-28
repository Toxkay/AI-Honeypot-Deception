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


@pytest.fixture(autouse=True)
def _clean_llm_state(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    llm.reset_runtime_state()
    yield
    llm.reset_runtime_state()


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

    class EmptyStrictModel(BaseModel):
        model_config = ConfigDict(extra="forbid")

    empty_res = generate("profile_update", "test", EmptyStrictModel)
    assert empty_res["status"] == "error"
    assert empty_res["data"] is None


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
    assert result["status"] == "fallback"
    assert AttackerProfile.model_validate(result["data"])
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
    assert seen_request["body"]["keep_alive"] == llm.DEFAULT_OLLAMA_KEEP_ALIVE
    assert "format" in seen_request["body"]


def test_ollama_provider_retries_once_on_invalid_schema_then_succeeds(monkeypatch):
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
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        body = json.loads(request.content)
        if calls == 1:
            return httpx.Response(
                200,
                json={"message": {"content": json.dumps({"actor_type": "human"})}},
            )
        # Second call should include validation error feedback.
        assert len(body["messages"]) == 3
        assert "Validation error:" in body["messages"][2]["content"]
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps(valid_profile)}},
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    result = generate("profile_update", "events here", AttackerProfile)
    assert calls == 2
    assert result["status"] == "ok"
    assert result["error"] is None
    assert AttackerProfile.model_validate(result["data"])


def test_ollama_provider_invalid_schema_falls_back_after_retry(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps({"actor_type": "human"})}},
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    result = generate("profile_update", "events here", AttackerProfile)
    assert calls == 2
    assert result["status"] == "fallback"
    assert AttackerProfile.model_validate(result["data"])
    assert "schema_invalid" in result["error"]


def test_ollama_provider_null_message_falls_back_with_invalid_json_error(monkeypatch):
    _mock_transport(
        monkeypatch,
        lambda req: httpx.Response(200, json={"message": None}),
    )
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    result = generate("profile_update", "events here", AttackerProfile)
    assert result["status"] == "fallback"
    assert AttackerProfile.model_validate(result["data"])
    assert "invalid json" in result["error"]


def test_ollama_provider_timeout_returns_fallback(monkeypatch):
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    _mock_transport(monkeypatch, timeout_handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    result = generate("profile_update", "events here", AttackerProfile)
    assert result["status"] == "fallback"
    assert AttackerProfile.model_validate(result["data"])
    assert result["error"].startswith("timeout:")


def test_cache_returns_cached_result_without_second_call(monkeypatch):
    valid_profile = {
        "schema_version": "0.2",
        "actor_type": "human",
        "goal": "credential_hunting",
        "target_keywords": ["aws"],
        "skill_level": "medium",
        "domain": "both",
        "environment": "linux_server",
        "confidence": 0.72,
        "events_seen": 4,
    }
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps(valid_profile)}},
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    first = generate("profile_update", "same prompt", AttackerProfile)
    second = generate("profile_update", "same prompt", AttackerProfile)
    assert calls == 1
    assert first["status"] == "ok"
    assert first["source"] == "ollama"
    assert second["status"] == "ok"
    assert second["source"] == "cache"
    assert second["data"] == first["data"]


def test_circuit_breaker_opens_after_three_failures(monkeypatch):
    calls = 0

    def fail_handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("down", request=request)

    _mock_transport(monkeypatch, fail_handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    for _ in range(llm.CIRCUIT_FAILURE_THRESHOLD):
        res = generate("profile_update", "prompt", AttackerProfile)
        assert res["status"] == "fallback"
    assert calls == llm.CIRCUIT_FAILURE_THRESHOLD

    opened = generate("profile_update", "prompt", AttackerProfile)
    assert calls == llm.CIRCUIT_FAILURE_THRESHOLD
    assert opened["status"] == "fallback"
    assert opened["error"] == "circuit_open"


def test_circuit_breaker_half_open_allows_single_probe(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(llm.time, "monotonic", lambda: clock[0])
    for _ in range(llm.CIRCUIT_FAILURE_THRESHOLD):
        llm._record_failure("ollama")
    assert llm._is_circuit_open("ollama") is True

    # After cooldown expires, exactly one caller gets the half-open probe slot.
    clock[0] += llm.CIRCUIT_COOLDOWN_S + 1.0
    assert llm._is_circuit_open("ollama") is False
    assert llm._is_circuit_open("ollama") is True

    # Recording success clears the breaker.
    llm._record_success("ollama")
    assert llm._is_circuit_open("ollama") is False


def test_cache_evicts_oldest_entries_beyond_max_size(monkeypatch):
    monkeypatch.setattr(llm, "MAX_CACHE_SIZE", 2)
    llm._cache_set(("profile_update", "0.1", "S", "k1"), ({"a": 1}, "m"))
    llm._cache_set(("profile_update", "0.1", "S", "k2"), ({"a": 2}, "m"))
    llm._cache_set(("profile_update", "0.1", "S", "k3"), ({"a": 3}, "m"))
    assert len(llm._CACHE) == 2
    assert ("profile_update", "0.1", "S", "k1") not in llm._CACHE
    assert ("profile_update", "0.1", "S", "k2") in llm._CACHE
    assert ("profile_update", "0.1", "S", "k3") in llm._CACHE


def test_cache_key_separates_different_schemas(monkeypatch):
    from brain.prompting import LLMProfileOutput

    k_full = llm._cache_key("profile_update", "same", "1.0", "sys", AttackerProfile)
    k_slim = llm._cache_key("profile_update", "same", "1.0", "sys", LLMProfileOutput)
    assert k_full != k_slim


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
    assert result["status"] == "fallback"
    assert ProposedAction.model_validate(result["data"])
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


def test_task_timeouts_and_max_tokens_cover_all_tasks():
    assert set(llm.TASK_TIMEOUTS_S.keys()) == set(llm.TASKS)
    assert set(llm.TASK_MAX_TOKENS.keys()) == set(llm.TASKS)
    assert all(v > 0 for v in llm.TASK_TIMEOUTS_S.values())
    assert all(v > 0 for v in llm.TASK_MAX_TOKENS.values())


def test_ollama_provider_sends_num_predict_repeat_penalty_and_schema_format(
    monkeypatch,
):
    seen_request = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_request["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "schema_version": "0.2",
                            "technique_id": "T1083",
                            "goal_hint": "reconnaissance",
                            "confidence": 0.8,
                        }
                    )
                }
            },
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    result = generate("reason_unlabelled", "find /opt -name '*.bak'", None)
    assert result["status"] == "ok"
    assert isinstance(seen_request["body"]["format"], dict)
    assert "technique_id" in seen_request["body"]["format"]["properties"]
    assert (
        seen_request["body"]["options"]["num_predict"]
        == llm.TASK_MAX_TOKENS["reason_unlabelled"]
    )
    assert seen_request["body"]["options"]["num_ctx"] == llm.DEFAULT_OLLAMA_NUM_CTX
    assert seen_request["body"]["options"]["repeat_penalty"] == 1.15


def test_ollama_num_ctx_env_override_and_invalid_fallback(monkeypatch):
    seen_num_ctx: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen_num_ctx.append(body["options"]["num_ctx"])
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "schema_version": "0.2",
                            "technique_id": "T1083",
                            "goal_hint": "reconnaissance",
                            "confidence": 0.8,
                        }
                    )
                }
            },
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    monkeypatch.setenv("OLLAMA_NUM_CTX", "16384")
    res1 = generate("reason_unlabelled", "p1", None)
    assert res1["status"] == "ok"

    monkeypatch.setenv("OLLAMA_NUM_CTX", "not_a_number")
    res2 = generate("reason_unlabelled", "p2", None)
    assert res2["status"] == "ok"

    monkeypatch.setenv("OLLAMA_NUM_CTX", "-100")
    res3 = generate("reason_unlabelled", "p3", None)
    assert res3["status"] == "ok"

    assert seen_num_ctx == [
        16384,
        llm.DEFAULT_OLLAMA_NUM_CTX,
        llm.DEFAULT_OLLAMA_NUM_CTX,
    ]


def test_ollama_provider_falls_back_to_json_format_when_no_schema_exists(monkeypatch):
    seen_request = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_request["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={"message": {"content": json.dumps({"ok": True})}},
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.delitem(llm.MODELS, "reason_unlabelled")

    result = generate("reason_unlabelled", "find /opt -name '*.bak'", None)
    assert result["status"] == "ok"
    assert seen_request["body"]["format"] == "json"


def test_retry_shares_single_deadline_budget_and_skips_when_exhausted(monkeypatch):
    seen_timeouts: list[float] = []
    clock = [100.0]

    def fake_perf_counter() -> float:
        return clock[0]

    def fake_post(url, payload, **kw):
        seen_timeouts.append(kw["timeout_s"])
        # Simulate attempt 0 taking 3.7s out of a 4.0s budget (leaving 0.3s < MIN_RETRY_BUDGET_S).
        clock[0] += 3.7
        return {"message": {"content": json.dumps({"actor_type": "human"})}}

    monkeypatch.setattr(llm.time, "perf_counter", fake_perf_counter)
    monkeypatch.setattr(llm, "_http_post_json", fake_post)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    res = generate("profile_update", "events", AttackerProfile)
    assert res["status"] == "fallback"
    assert "schema_invalid" in res["error"]
    assert len(seen_timeouts) == 1
    assert seen_timeouts[0] == pytest.approx(llm.TASK_TIMEOUTS_S["profile_update"])


def test_retry_receives_remaining_deadline_budget(monkeypatch):
    seen_timeouts: list[float] = []
    clock = [200.0]
    valid_profile = {
        "schema_version": "0.2",
        "actor_type": "human",
        "goal": "credential_hunting",
        "target_keywords": ["aws"],
        "skill_level": "medium",
        "domain": "both",
        "environment": "linux_server",
        "confidence": 0.72,
        "events_seen": 4,
    }

    def fake_perf_counter() -> float:
        return clock[0]

    def fake_post(url, payload, **kw):
        seen_timeouts.append(kw["timeout_s"])
        if len(seen_timeouts) == 1:
            clock[0] += 1.5
            return {"message": {"content": json.dumps({"actor_type": "human"})}}
        return {"message": {"content": json.dumps(valid_profile)}}

    monkeypatch.setattr(llm.time, "perf_counter", fake_perf_counter)
    monkeypatch.setattr(llm, "_http_post_json", fake_post)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    res = generate("profile_update", "events", AttackerProfile)
    assert res["status"] == "ok"
    assert len(seen_timeouts) == 2
    assert seen_timeouts[0] == pytest.approx(4.0)
    assert seen_timeouts[1] == pytest.approx(2.5)


def test_cache_hits_across_different_random_nonce_boundaries(monkeypatch):
    from brain.prompting import LLM_OUTPUT_SCHEMAS, build_prompt

    calls = 0
    slim_profile = {
        "actor_type": "human",
        "goal": "credential_hunting",
        "target_keywords": ["aws"],
        "skill_level": "medium",
        "domain": "network",
        "environment": "linux_server",
        "confidence": 0.8,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200, json={"message": {"content": json.dumps(slim_profile)}}
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")

    p1 = build_prompt("profile_update", attacker_data=[{"command": "cat ~/.aws/creds"}])
    p2 = build_prompt("profile_update", attacker_data=[{"command": "cat ~/.aws/creds"}])
    assert p1["user"] != p2["user"]

    r1 = generate(
        "profile_update",
        p1["user"],
        LLM_OUTPUT_SCHEMAS["profile_update"],
        prompt_version=p1["prompt_version"],
        system_prompt=p1["system"],
    )
    r2 = generate(
        "profile_update",
        p2["user"],
        LLM_OUTPUT_SCHEMAS["profile_update"],
        prompt_version=p2["prompt_version"],
        system_prompt=p2["system"],
    )
    assert calls == 1
    assert r1["source"] == "ollama"
    assert r2["source"] == "cache"
    assert r2["data"] == r1["data"]


def test_cache_key_separates_provider_and_model(monkeypatch):
    k1 = llm._cache_key("profile_update", "p", "1.0", provider="ollama", model_id="m1")
    k2 = llm._cache_key("profile_update", "p", "1.0", provider="ollama", model_id="m2")
    k3 = llm._cache_key("profile_update", "p", "1.0", provider="api", model_id="m1")
    assert len({k1, k2, k3}) == 3

    calls = 0
    valid_profile = {
        "schema_version": "0.2",
        "actor_type": "human",
        "goal": "credential_hunting",
        "target_keywords": ["aws"],
        "skill_level": "medium",
        "domain": "network",
        "environment": "linux_server",
        "confidence": 0.8,
        "events_seen": 3,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200, json={"message": {"content": json.dumps(valid_profile)}}
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3:8b")
    r1 = generate("profile_update", "same prompt", AttackerProfile)
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3:4b")
    r2 = generate("profile_update", "same prompt", AttackerProfile)
    assert calls == 2
    assert r1["source"] == "ollama"
    assert r2["source"] == "ollama"
    assert r2["model_id"] == "qwen3:4b"


def test_api_provider_sends_max_tokens(monkeypatch):
    seen_body = {}
    valid_action = {
        "schema_version": "0.2",
        "action": "flag_for_soc",
        "severity": "high",
        "rationale": "Honeytoken used.",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        seen_body.update(json.loads(request.content))
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(valid_action)}}]},
        )

    _mock_transport(monkeypatch, handler)
    monkeypatch.setenv("LLM_PROVIDER", "api")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("API_MODEL", "gemini-3.5-flash-lite")

    result = generate("propose_action", "profile here", ProposedAction)
    assert result["status"] == "ok"
    assert seen_body["max_tokens"] == llm.TASK_MAX_TOKENS["propose_action"]
