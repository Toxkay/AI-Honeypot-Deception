import os
import time

from pydantic import BaseModel, ValidationError

from brain.llm_stub import MODELS, TASKS
from brain.llm_stub import generate as stub_generate

# Default settings and supported providers for the LLM access layer.
DEFAULT_PROVIDER = "stub"
DEFAULT_PROMPT_VERSION = "0.1"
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


def _call_ollama(
    task: str,
    prompt: str,
    schema: type[BaseModel] | None,
    *,
    scenario: str,
    prompt_version: str,
    start: float,
) -> dict:
    # Placeholder for local Ollama (Qwen3) calls, to be wired up with httpx.
    model_id = os.environ.get("OLLAMA_MODEL", "unconfigured")
    return make_result(
        "error",
        None,
        "ollama provider not implemented yet",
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
) -> dict:
    # Placeholder for hosted API calls, to be wired up with httpx.
    model_id = os.environ.get("API_MODEL", "unconfigured")
    return make_result(
        "error",
        None,
        "api provider not implemented yet",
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
