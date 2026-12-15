import json
import os
import time

import httpx
from pydantic import BaseModel, ValidationError

from brain.llm_stub import MODELS, TASKS
from brain.llm_stub import generate as stub_generate

# Default settings and supported providers for the LLM access layer.
DEFAULT_PROVIDER = "stub"
DEFAULT_PROMPT_VERSION = "0.1"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "qwen3:8b"
DEFAULT_API_URL = "https://api.openai.com/v1/chat/completions"
DEFAULT_TIMEOUT_S = 30.0
PROVIDERS = ("stub", "ollama", "api")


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


def _call_stub(
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    prompt_version: str,
    start: float,
) -> dict:
    # Run the Phase 0 fixture stub and update version and timing fields.
    result = stub_generate(task, prompt=prompt, scenario=scenario)
    result["prompt_version"] = prompt_version
    result["latency_ms"] = round((time.perf_counter() - start) * 1000, 2)

    # Re-validate the stub data if the caller passed a schema.
    if result["status"] in ("ok", "fallback") and schema is not None:
        validated, err = _validate_schema(result["data"], schema)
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
        return None, f"invalid json: {e}"
    if not isinstance(parsed, dict):
        return None, "model response must be a JSON object"
    return parsed, None


def _http_post_json(
    url: str,
    payload: dict,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    # Send a JSON POST request through httpx and return the decoded response body.
    with httpx.Client(timeout=timeout_s, transport=transport) as client:
        resp = client.post(url, json=payload, headers=headers)
        resp.raise_for_status()
        return resp.json()


def _finish_provider_response(
    raw_content: str,
    schema: type[BaseModel] | None,
    *,
    source: str,
    model_id: str,
    prompt_version: str,
    start: float,
) -> dict:
    # Parse model text as JSON, validate against schema if given, and build result.
    parsed, parse_err = _parse_json_text(raw_content)
    if parse_err is not None:
        return make_result(
            "error",
            None,
            parse_err,
            source=source,
            model_id=model_id,
            prompt_version=prompt_version,
            start=start,
        )

    validated, val_err = _validate_schema(parsed, schema)
    if val_err is not None:
        return make_result(
            "error",
            None,
            val_err,
            source=source,
            model_id=model_id,
            prompt_version=prompt_version,
            start=start,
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


def _call_ollama(
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    prompt_version: str,
    start: float,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    # Call a local Ollama server (Qwen3) using /api/chat with thinking disabled.
    base_url = (
        os.environ.get("OLLAMA_URL", DEFAULT_OLLAMA_URL).strip() or DEFAULT_OLLAMA_URL
    )
    model_id = (
        os.environ.get("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip()
        or DEFAULT_OLLAMA_MODEL
    )
    url = f"{base_url.rstrip('/')}/api/chat"

    payload: dict = {
        "model": model_id,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "think": False,
        "options": {"temperature": 0.1},
    }
    if schema is not None:
        payload["format"] = schema.model_json_schema()

    try:
        body = _http_post_json(url, payload, transport=transport)
        raw_content = (body.get("message") or {}).get("content") or ""
    except Exception as e:  # noqa: BLE001
        return make_result(
            "error",
            None,
            f"provider_error: {e}",
            source="ollama",
            model_id=model_id,
            prompt_version=prompt_version,
            start=start,
        )

    return _finish_provider_response(
        raw_content,
        schema,
        source="ollama",
        model_id=model_id,
        prompt_version=prompt_version,
        start=start,
    )


def _call_api(
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    prompt_version: str,
    start: float,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    # Call an OpenAI-compatible hosted chat completions endpoint.
    api_url = os.environ.get("API_URL", DEFAULT_API_URL).strip() or DEFAULT_API_URL
    api_key = os.environ.get("API_KEY", "").strip()
    model_id = os.environ.get("API_MODEL", "").strip() or "unconfigured"

    if not api_key:
        return make_result(
            "error",
            None,
            "provider_error: API_KEY is not set",
            source="api",
            model_id=model_id,
            prompt_version=prompt_version,
            start=start,
        )
    if model_id == "unconfigured":
        return make_result(
            "error",
            None,
            "provider_error: API_MODEL is not set",
            source="api",
            model_id=model_id,
            prompt_version=prompt_version,
            start=start,
        )

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": model_id,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
    }

    try:
        body = _http_post_json(api_url, payload, headers=headers, transport=transport)
        choices = body.get("choices") or []
        message = (choices[0].get("message") or {}) if choices else {}
        raw_content = message.get("content") or ""
    except Exception as e:  # noqa: BLE001
        return make_result(
            "error",
            None,
            f"provider_error: {e}",
            source="api",
            model_id=model_id,
            prompt_version=prompt_version,
            start=start,
        )

    return _finish_provider_response(
        raw_content,
        schema,
        source="api",
        model_id=model_id,
        prompt_version=prompt_version,
        start=start,
    )


# Map each LLM_PROVIDER name to its handler function.
_DISPATCH = {
    "stub": _call_stub,
    "ollama": _call_ollama,
    "api": _call_api,
}


def generate(
    task: str,
    prompt: str = "",
    schema: type[BaseModel] | None = None,
    *,
    scenario: str = "default",
    prompt_version: str = DEFAULT_PROMPT_VERSION,
) -> dict:
    """Run an LLM task through the configured provider. Never raises."""
    # Start the latency timer and read which provider to use (default: stub).
    start = time.perf_counter()
    provider = os.environ.get("LLM_PROVIDER", DEFAULT_PROVIDER).strip().lower()
    if not provider:
        provider = DEFAULT_PROVIDER

    try:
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
        return handler(
            task,
            prompt,
            effective_schema,
            scenario=scenario,
            prompt_version=prompt_version,
            start=start,
        )
    except Exception as e:  # noqa: BLE001 (generate must never raise)
        # Catch any unexpected failure so callers always get a result dict.
        return make_result(
            "error",
            None,
            str(e),
            source=provider,
            model_id="unconfigured",
            prompt_version=prompt_version,
            start=start,
        )
