import copy
import json
import time
from pathlib import Path

from pydantic import ValidationError

from brain.contracts import (
    AttackerProfile,
    GeneratedArtifact,
    ProposedAction,
    SocSummary,
    UnlabelledReasoning,
)
from brain.fallbacks import (
    ACTIVE_FILE_ARTIFACT_TYPE_VALUES,
    get_fallback_artifact,
    load_fallback_artifacts,
)

# LLM stub for Phase 0.
# With LLM_PROVIDER=stub there is no model call, generate() just returns the
# pre-written answers from fixtures.json. The real layer (Phase 1) should
# return the same shape of result so the rest of the system does not change.

FIXTURES_FILE = Path(__file__).parent / "fixtures.json"
_FIXTURES_CACHE: tuple[tuple[Path, int, int], dict] | None = None


def _load_fixtures() -> dict:
    global _FIXTURES_CACHE
    path = FIXTURES_FILE.resolve()
    st = path.stat()
    key = (path, st.st_mtime_ns, st.st_size)
    if _FIXTURES_CACHE is None or _FIXTURES_CACHE[0] != key:
        _FIXTURES_CACHE = (key, json.loads(path.read_text(encoding="utf-8")))
    return _FIXTURES_CACHE[1]


# the five tasks the brain can ask the LLM to do
TASKS = [
    "profile_update",
    "propose_action",
    "generate_artifact",
    "reason_unlabelled",
    "soc_summary",
]

# model used to check the answer of each task
MODELS = {
    "profile_update": AttackerProfile,
    "propose_action": ProposedAction,
    "generate_artifact": GeneratedArtifact,
    "reason_unlabelled": UnlabelledReasoning,
    "soc_summary": SocSummary,
}


def make_result(status, data, error, start):
    # every call returns the same keys, so other code can always read them
    return {
        "status": status,  # ok, fallback or error
        "data": data,  # the llm answer (None if there was an error)
        "error": error,  # what went wrong (None if ok)
        "source": "stub",
        "model_id": "stub",
        "prompt_version": "0.1",
        "latency_ms": round((time.perf_counter() - start) * 1000, 2),
    }


def generate(task, prompt="", scenario="default"):
    # task: one of TASKS
    # prompt: not used by the stub, the real layer will send it to the model
    # scenario: which fixture to return, for example "recon"
    # never raises, a problem comes back as status "error"
    start = time.perf_counter()
    try:
        if task not in TASKS:
            return make_result("error", None, "unknown task " + task, start)

        fixtures = _load_fixtures()
        options = fixtures[task]

        # use the requested scenario if it exists; for generate_artifact also support
        # per-type static runtime fallbacks ("<type>" or "<type>:honeytoken").
        if scenario in options:
            data = copy.deepcopy(options[scenario])
        elif task == "generate_artifact" and scenario.endswith(":honeytoken"):
            prefix = scenario[: -len(":honeytoken")]
            variant = (
                load_fallback_artifacts().get(prefix, {}).get("honeytoken")
                if prefix in ACTIVE_FILE_ARTIFACT_TYPE_VALUES
                else None
            )
            if variant is not None:
                data = get_fallback_artifact(
                    prefix, honeytoken_kind=variant["honeytoken_kind"]
                )
            else:
                data = copy.deepcopy(options.get("honeytoken", options["default"]))
        elif (
            task == "generate_artifact" and scenario in ACTIVE_FILE_ARTIFACT_TYPE_VALUES
        ):
            data = get_fallback_artifact(scenario)
        else:
            data = copy.deepcopy(options["default"])

        # check the answer with the pydantic model (only for tasks that have one)
        if task in MODELS:
            try:
                MODELS[task].model_validate(data)
            except ValidationError as e:
                # the fixture is broken, so use the default one as a fallback,
                # but only if the default itself passes the contract
                default_data = copy.deepcopy(options["default"])
                try:
                    MODELS[task].model_validate(default_data)
                except ValidationError:
                    return make_result("error", None, str(e), start)
                return make_result("fallback", default_data, str(e), start)

        return make_result("ok", data, None, start)
    except Exception as e:  # noqa: BLE001 (generate must never raise)
        return make_result("error", None, str(e), start)
