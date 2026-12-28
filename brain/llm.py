import atexit
import copy
import hashlib
import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict

import httpx
from pydantic import BaseModel, ValidationError

from brain.events import classify_error_kind, emit_llm_call
from brain.llm_stub import MODELS, TASKS
from brain.llm_stub import generate as stub_generate

# Default settings and supported providers for the LLM access layer.
DEFAULT_PROVIDER = "stub"
DEFAULT_PROMPT_VERSION = "0.1"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "qwen3:8b"
DEFAULT_OLLAMA_KEEP_ALIVE = "10m"
# Fits real build_universe_slice() + build_world_state_slice() (~16K chars) +
# attacker_data + 768 output tokens while staying inside 8 GB VRAM on H1 (qwen3:8b).
DEFAULT_OLLAMA_NUM_CTX = 8192
DEFAULT_API_URL = "https://api.openai.com/v1/chat/completions"
DEFAULT_TIMEOUT_S = 30.0
PROVIDERS = ("stub", "ollama", "api")

# Per-task timeouts (seconds), tuned from warm H1 (qwen3:8b, think=false, v1 prompts + slim schemas)
# measurements in brain/docs/MODEL_TESTING.md (~2x headroom for live tasks, ~3x/15s floor for post-session summary).
TASK_TIMEOUTS_S: dict[str, float] = {
    "profile_update": 4.0,
    "propose_action": 4.0,
    "generate_artifact": 26.0,
    "reason_unlabelled": 4.0,
    "soc_summary": 15.0,
}

DEFAULT_MAX_TOKENS = 512
# Per-task output token caps (num_predict) to prevent runaway repetition loops on local models.
TASK_MAX_TOKENS: dict[str, int] = {
    "profile_update": 256,
    "propose_action": 256,
    "generate_artifact": 768,
    "reason_unlabelled": 192,
    "soc_summary": 512,
}

# Circuit breaker and cache settings (placeholder values per brain/docs/BRAIN.md / Semester 1 plan).
CIRCUIT_FAILURE_THRESHOLD = 3
CIRCUIT_COOLDOWN_S = 60.0
MAX_CACHE_SIZE = 256
# Minimum remaining seconds in the shared deadline budget required to attempt a schema retry.
MIN_RETRY_BUDGET_S = 0.5

# In-memory bounded response cache and per-provider circuit breaker state
# (guarded by _STATE_LOCK so Redis consumer and HTTP handlers can share one process).
_STATE_LOCK = threading.Lock()
_CACHE: OrderedDict[tuple[str, ...], tuple[dict, str]] = OrderedDict()
_CIRCUIT_STATE: dict[str, dict[str, float | int]] = {}
_HTTP_CLIENT: httpx.Client | None = None
_NONCE_MARKER_RE = re.compile(r"<<<(END_)?UNTRUSTED_DATA_[0-9a-f]{16}>>>")


def _get_http_client() -> httpx.Client:
    global _HTTP_CLIENT
    with _STATE_LOCK:
        if _HTTP_CLIENT is None or _HTTP_CLIENT.is_closed:
            _HTTP_CLIENT = httpx.Client()
        return _HTTP_CLIENT


def _close_http_client() -> None:
    global _HTTP_CLIENT
    with _STATE_LOCK:
        client = _HTTP_CLIENT
        _HTTP_CLIENT = None
    if client is not None and not client.is_closed:
        client.close()


atexit.register(_close_http_client)


def clear_cache() -> None:
    """Clear the in-memory LLM response cache."""
    with _STATE_LOCK:
        _CACHE.clear()


def reset_circuit_breaker() -> None:
    """Reset failure counts and open-circuit timers for all providers."""
    with _STATE_LOCK:
        _CIRCUIT_STATE.clear()


def reset_runtime_state() -> None:
    """Reset cache, circuit breaker, and pooled HTTP client (useful in tests)."""
    clear_cache()
    reset_circuit_breaker()
    _close_http_client()


def _resolve_ollama_num_ctx() -> int:
    raw = os.environ.get("OLLAMA_NUM_CTX", "").strip()
    if not raw:
        return DEFAULT_OLLAMA_NUM_CTX
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_OLLAMA_NUM_CTX
    return value if value > 0 else DEFAULT_OLLAMA_NUM_CTX


def _normalize_prompt_for_cache(prompt: str) -> str:
    """Strip per-call random nonce hex so identical attacker inputs hit the cache."""
    return _NONCE_MARKER_RE.sub(r"<<<\1UNTRUSTED_DATA>>>", prompt)


def resolve_provider() -> str:
    return (
        os.environ.get("LLM_PROVIDER", DEFAULT_PROVIDER).strip().lower()
        or DEFAULT_PROVIDER
    )


def resolve_model_id(provider: str) -> str:
    if provider == "ollama":
        return (
            os.environ.get("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip()
            or DEFAULT_OLLAMA_MODEL
        )
    if provider == "api":
        return os.environ.get("API_MODEL", "").strip() or "unconfigured"
    return provider


def _cache_key(
    task: str,
    prompt: str,
    prompt_version: str,
    system_prompt: str | None = None,
    schema: type[BaseModel] | None = None,
    *,
    provider: str = "",
    model_id: str = "",
) -> tuple[str, ...]:
    normalized = _normalize_prompt_for_cache(prompt)
    combined = f"{system_prompt or ''}\x00{normalized}"
    prompt_hash = hashlib.sha256(combined.encode("utf-8")).hexdigest()
    schema_name = schema.__qualname__ if schema is not None else ""
    return (provider, model_id, task, prompt_version, schema_name, prompt_hash)


def _cache_get(key: tuple[str, ...]) -> tuple[dict, str] | None:
    with _STATE_LOCK:
        cached = _CACHE.get(key)
        if cached is None:
            return None
        _CACHE.move_to_end(key)
        return copy.deepcopy(cached[0]), cached[1]


def _cache_set(key: tuple[str, ...], value: tuple[dict, str]) -> None:
    with _STATE_LOCK:
        _CACHE[key] = value
        _CACHE.move_to_end(key)
        while len(_CACHE) > MAX_CACHE_SIZE:
            _CACHE.popitem(last=False)


def _get_timeout_s(task: str) -> float:
    return TASK_TIMEOUTS_S.get(task, DEFAULT_TIMEOUT_S)


def _get_max_tokens(task: str) -> int:
    return TASK_MAX_TOKENS.get(task, DEFAULT_MAX_TOKENS)


def _is_circuit_open(provider: str) -> bool:
    with _STATE_LOCK:
        state = _CIRCUIT_STATE.get(provider)
        if not state:
            return False
        open_until = float(state.get("open_until", 0.0))
        if open_until <= 0.0:
            return False
        now = time.monotonic()
        if now >= open_until:
            # Reserve a single half-open probe slot so concurrent callers fail fast.
            state["open_until"] = now + CIRCUIT_COOLDOWN_S
            return False
        return True


def _record_success(provider: str) -> None:
    with _STATE_LOCK:
        _CIRCUIT_STATE.pop(provider, None)


def _record_failure(provider: str) -> None:
    with _STATE_LOCK:
        state = _CIRCUIT_STATE.setdefault(provider, {"failures": 0, "open_until": 0.0})
        failures = int(state["failures"]) + 1
        state["failures"] = failures
        if failures >= CIRCUIT_FAILURE_THRESHOLD:
            state["open_until"] = time.monotonic() + CIRCUIT_COOLDOWN_S


def make_result(
    status: str,
    data: dict | None,
    error: str | None,
    *,
    source: str,
    model_id: str,
    prompt_version: str,
    start: float,
) -> dict:
    # Build the standard 7-key result dict used by every provider and error path.
    return {
        "status": status,
        "data": data,
        "error": error,
        "source": source,
        "model_id": model_id,
        "prompt_version": prompt_version,
        "latency_ms": round((time.perf_counter() - start) * 1000, 2),
    }


def _validate_schema(
    data: dict | None, schema: type[BaseModel] | None
) -> tuple[dict | None, str | None]:
    # Skip validation if no schema was given or there is no data to check.
    if schema is None or data is None:
        return data, None
    # Check the data against the Pydantic schema and return plain JSON-safe fields.
    try:
        validated = schema.model_validate(data)
        return validated.model_dump(mode="json"), None
    except ValidationError as e:
        return None, str(e)


def _validate_fixture(
    task: str, data: dict | None, schema: type[BaseModel] | None
) -> tuple[dict | None, str | None]:
    """Validate fixture data against schema, projecting full fixtures for slim base schemas."""
    if schema is None or data is None:
        return data, None
    full_model = MODELS.get(task)
    if (
        full_model is not None
        and bool(schema.model_fields)
        and set(schema.model_fields).issubset(full_model.model_fields)
    ):
        full_valid, full_err = _validate_schema(data, full_model)
        if full_err is not None or full_valid is None:
            return None, full_err
        projected = {k: v for k, v in full_valid.items() if k in schema.model_fields}
        return _validate_schema(projected, schema)
    return _validate_schema(data, schema)


def _fallback_result(
    task: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    error: str,
    source: str,
    model_id: str,
    prompt_version: str,
    start: float,
) -> dict:
    # Try to serve a validated fixture answer so the system keeps working.
    stub_res = stub_generate(task, prompt="", scenario=scenario)
    if stub_res["status"] in ("ok", "fallback") and stub_res["data"] is not None:
        validated, val_err = _validate_fixture(task, stub_res["data"], schema)
        if val_err is None:
            return make_result(
                "fallback",
                validated,
                error,
                source=source,
                model_id=model_id,
                prompt_version=prompt_version,
                start=start,
            )
    return make_result(
        "error",
        None,
        error,
        source=source,
        model_id=model_id,
        prompt_version=prompt_version,
        start=start,
    )


def _call_stub(
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    prompt_version: str,
    start: float,
    system_prompt: str | None = None,
) -> dict:
    # Run the Phase 0 fixture stub and update version and timing fields.
    result = stub_generate(task, prompt=prompt, scenario=scenario)
    result["prompt_version"] = prompt_version
    result["latency_ms"] = round((time.perf_counter() - start) * 1000, 2)

    # Re-validate the stub data if the caller passed a schema.
    if result["status"] in ("ok", "fallback") and schema is not None:
        validated, err = _validate_fixture(task, result["data"], schema)
        if err is not None:
            return make_result(
                "error",
                None,
                err,
                source="stub",
                model_id="stub",
                prompt_version=prompt_version,
                start=start,
            )
        result["data"] = validated
    return result


def _parse_json_text(raw: str) -> tuple[dict | None, str | None]:
    # Strip optional markdown code fences before parsing JSON.
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 2 and lines[-1].strip() == "```":
            text = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as e:
        return None, f"schema_invalid: invalid json: {e}"
    if not isinstance(parsed, dict):
        return None, "schema_invalid: model response must be a JSON object"
    return parsed, None


def _http_post_json(
    url: str,
    payload: dict,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    # Reuse a pooled httpx.Client in production; use an ephemeral client for injected transports.
    if transport is not None:
        with httpx.Client(timeout=timeout_s, transport=transport) as client:
            resp = client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            return resp.json()
    resp = _get_http_client().post(
        url, json=payload, headers=headers, timeout=timeout_s
    )
    resp.raise_for_status()
    return resp.json()


def _parse_and_validate(
    raw_content: str, schema: type[BaseModel] | None
) -> tuple[dict | None, str | None]:
    parsed, parse_err = _parse_json_text(raw_content)
    if parse_err is not None:
        return None, parse_err
    validated, val_err = _validate_schema(parsed, schema)
    if val_err is not None:
        return None, f"schema_invalid: {val_err}"
    return validated, None


def _retry_message(validation_error: str) -> str:
    return (
        "Your previous response did not match the required JSON schema. "
        f"Validation error: {validation_error}\n"
        "Respond with ONLY a valid JSON object matching the schema."
    )


def _call_with_retry(
    send_messages,
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    source: str,
    model_id: str,
    prompt_version: str,
    start: float,
    timeout_s: float,
    system_prompt: str | None = None,
) -> dict:
    # Send initial prompt; on invalid JSON or schema error, retry once within one shared deadline.
    messages: list[dict[str, str]] = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})
    last_error = "provider_error: no response"
    deadline = start + timeout_s

    for attempt in range(2):
        remaining = deadline - time.perf_counter()
        if attempt == 1 and remaining < MIN_RETRY_BUDGET_S:
            break
        attempt_timeout_s = max(remaining, 0.1) if attempt == 0 else remaining
        try:
            raw_content = send_messages(messages, attempt_timeout_s)
        except httpx.TimeoutException as e:
            _record_failure(source)
            return _fallback_result(
                task,
                schema,
                scenario=scenario,
                error=f"timeout: {e}",
                source=source,
                model_id=model_id,
                prompt_version=prompt_version,
                start=start,
            )
        except Exception as e:  # noqa: BLE001
            _record_failure(source)
            return _fallback_result(
                task,
                schema,
                scenario=scenario,
                error=f"provider_error: {e}",
                source=source,
                model_id=model_id,
                prompt_version=prompt_version,
                start=start,
            )

        validated, err = _parse_and_validate(raw_content, schema)
        if err is None:
            _record_success(source)
            if validated is not None:
                _cache_set(
                    _cache_key(
                        task,
                        prompt,
                        prompt_version,
                        system_prompt,
                        schema,
                        provider=source,
                        model_id=model_id,
                    ),
                    (copy.deepcopy(validated), model_id),
                )
            return make_result(
                "ok",
                validated,
                None,
                source=source,
                model_id=model_id,
                prompt_version=prompt_version,
                start=start,
            )

        last_error = err
        if attempt == 0:
            messages = [
                *messages,
                {"role": "assistant", "content": raw_content},
                {"role": "user", "content": _retry_message(err)},
            ]

    _record_failure(source)
    return _fallback_result(
        task,
        schema,
        scenario=scenario,
        error=last_error,
        source=source,
        model_id=model_id,
        prompt_version=prompt_version,
        start=start,
    )


def _call_ollama(
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    prompt_version: str,
    start: float,
    system_prompt: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    # Call a local Ollama server (Qwen3) using /api/chat with thinking disabled.
    base_url = (
        os.environ.get("OLLAMA_URL", DEFAULT_OLLAMA_URL).strip() or DEFAULT_OLLAMA_URL
    )
    model_id = resolve_model_id("ollama")
    keep_alive = (
        os.environ.get("OLLAMA_KEEP_ALIVE", DEFAULT_OLLAMA_KEEP_ALIVE).strip()
        or DEFAULT_OLLAMA_KEEP_ALIVE
    )
    url = f"{base_url.rstrip('/')}/api/chat"
    timeout_s = _get_timeout_s(task)

    def send_messages(messages: list[dict[str, str]], attempt_timeout_s: float) -> str:
        payload: dict = {
            "model": model_id,
            "messages": messages,
            "stream": False,
            "think": False,
            "keep_alive": keep_alive,
            "options": {
                "temperature": 0.1,
                "num_ctx": _resolve_ollama_num_ctx(),
                "num_predict": _get_max_tokens(task),
                "repeat_penalty": 1.15,
            },
        }
        payload["format"] = schema.model_json_schema() if schema is not None else "json"
        body = _http_post_json(
            url, payload, timeout_s=attempt_timeout_s, transport=transport
        )
        return (body.get("message") or {}).get("content") or ""

    return _call_with_retry(
        send_messages,
        task,
        prompt,
        schema,
        scenario=scenario,
        source="ollama",
        model_id=model_id,
        prompt_version=prompt_version,
        start=start,
        timeout_s=timeout_s,
        system_prompt=system_prompt,
    )


def _call_api(
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    prompt_version: str,
    start: float,
    system_prompt: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    # Call an OpenAI-compatible hosted chat completions endpoint.
    api_url = os.environ.get("API_URL", DEFAULT_API_URL).strip() or DEFAULT_API_URL
    api_key = os.environ.get("API_KEY", "").strip()
    model_id = resolve_model_id("api")
    timeout_s = _get_timeout_s(task)

    if not api_key:
        _record_failure("api")
        return _fallback_result(
            task,
            schema,
            scenario=scenario,
            error="provider_error: API_KEY is not set",
            source="api",
            model_id=model_id,
            prompt_version=prompt_version,
            start=start,
        )
    if model_id == "unconfigured":
        _record_failure("api")
        return _fallback_result(
            task,
            schema,
            scenario=scenario,
            error="provider_error: API_MODEL is not set",
            source="api",
            model_id=model_id,
            prompt_version=prompt_version,
            start=start,
        )

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    def send_messages(messages: list[dict[str, str]], attempt_timeout_s: float) -> str:
        payload = {
            "model": model_id,
            "messages": messages,
            "temperature": 0.1,
            "max_tokens": _get_max_tokens(task),
            "response_format": {"type": "json_object"},
        }
        body = _http_post_json(
            api_url,
            payload,
            headers=headers,
            timeout_s=attempt_timeout_s,
            transport=transport,
        )
        choices = body.get("choices") or []
        message = (choices[0].get("message") or {}) if choices else {}
        return message.get("content") or ""

    return _call_with_retry(
        send_messages,
        task,
        prompt,
        schema,
        scenario=scenario,
        source="api",
        model_id=model_id,
        prompt_version=prompt_version,
        start=start,
        timeout_s=timeout_s,
        system_prompt=system_prompt,
    )


# Map each LLM_PROVIDER name to its handler function.
_DISPATCH = {
    "stub": _call_stub,
    "ollama": _call_ollama,
    "api": _call_api,
}


def _run_generate(
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    provider: str,
    scenario: str,
    prompt_version: str,
    system_prompt: str | None,
    start: float,
) -> dict:
    # Reject unknown task names before calling any provider.
    if task not in TASKS:
        return make_result(
            "error",
            None,
            f"unknown task: {task}",
            source=provider,
            model_id=provider if provider == "stub" else "unconfigured",
            prompt_version=prompt_version,
            start=start,
        )

    # Look up the provider handler; return an error if LLM_PROVIDER is invalid.
    handler = _DISPATCH.get(provider)
    if handler is None:
        return make_result(
            "error",
            None,
            f"unknown provider: {provider}",
            source=provider,
            model_id="unconfigured",
            prompt_version=prompt_version,
            start=start,
        )

    # Use the caller's schema, or fall back to the default contract for this task.
    effective_schema = schema if schema is not None else MODELS.get(task)

    if provider != "stub":
        model_id = resolve_model_id(provider)
        cache_key = _cache_key(
            task,
            prompt,
            prompt_version,
            system_prompt,
            effective_schema,
            provider=provider,
            model_id=model_id,
        )
        cached = _cache_get(cache_key)
        if cached is not None:
            cached_data, cached_model = cached
            validated, val_err = _validate_schema(cached_data, effective_schema)
            if val_err is None:
                return make_result(
                    "ok",
                    validated,
                    None,
                    source="cache",
                    model_id=cached_model,
                    prompt_version=prompt_version,
                    start=start,
                )

        if _is_circuit_open(provider):
            return _fallback_result(
                task,
                effective_schema,
                scenario=scenario,
                error="circuit_open",
                source=provider,
                model_id=model_id,
                prompt_version=prompt_version,
                start=start,
            )

    return handler(
        task,
        prompt,
        effective_schema,
        scenario=scenario,
        prompt_version=prompt_version,
        start=start,
        system_prompt=system_prompt,
    )


def generate(
    task: str,
    prompt: str = "",
    schema: type[BaseModel] | None = None,
    *,
    scenario: str = "default",
    prompt_version: str = DEFAULT_PROMPT_VERSION,
    system_prompt: str | None = None,
    session_id: str | None = None,
    identity_id: str | None = None,
) -> dict:
    """Run an LLM task through the configured provider. Never raises."""
    start = time.perf_counter()
    provider = resolve_provider()

    try:
        result = _run_generate(
            task,
            prompt,
            schema,
            provider=provider,
            scenario=scenario,
            prompt_version=prompt_version,
            system_prompt=system_prompt,
            start=start,
        )
    except Exception as e:  # noqa: BLE001 (generate must never raise)
        # Catch any unexpected failure so callers always get a result dict.
        result = make_result(
            "error",
            None,
            str(e),
            source=provider,
            model_id="unconfigured",
            prompt_version=prompt_version,
            start=start,
        )

    try:
        emit_llm_call(
            task,
            result,
            session_id=session_id,
            identity_id=identity_id,
        )
    except Exception as exc:  # noqa: BLE001 - generate must never raise
        logging.getLogger("brain.llm").warning("emit_llm_call failed: %s", exc)
    if result["status"] != "ok" and result["source"] != "stub":
        logging.getLogger("brain.llm").warning(
            "llm %s %s (source=%s model=%s error_kind=%s latency_ms=%.1f)",
            task,
            result["status"],
            result["source"],
            result["model_id"],
            classify_error_kind(result.get("error")),
            result["latency_ms"],
        )
    return result
