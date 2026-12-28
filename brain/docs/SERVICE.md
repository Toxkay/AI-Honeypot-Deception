# Brain Service & State Machine (`brain/service.py`, `brain/api.py`, `brain/state.py`)

Operational reference for running the Brain service, configuring providers, and how the per-identity state machine consumes Redis events. For message and HTTP payload schemas, see [BRAIN.md](BRAIN.md).

## Running the service

Local (from the repo root):

```bash
uv run python -m brain.service
```

Container ([`brain/Dockerfile`](../Dockerfile)): exposes port `8100` and runs `python -m brain.service`. The process runs a FastAPI/Uvicorn HTTP server alongside a background Redis consumer thread (`brain-consumer`).

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `REDIS_URL` | `redis://127.0.0.1:6379/0` | Redis URL for consuming `events`, publishing `profiles`/`actions`, and emitting `llm_call` events. |
| `BRAIN_HOST` | `0.0.0.0` | Uvicorn bind address. |
| `BRAIN_PORT` | `8100` | Uvicorn port (`GET /health`, `POST /generate-artifact`). |
| `LLM_PROVIDER` | `stub` | Provider adapter: `stub`, `ollama`, or `api`. |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Local Ollama server base URL. |
| `OLLAMA_MODEL` | `qwen3:8b` | Ollama model ID (H1 baseline). |
| `OLLAMA_NUM_CTX` | `8192` | Ollama context window (fits real ~16K-char context slices inside 8 GB VRAM). |
| `OLLAMA_KEEP_ALIVE` | `10m` | Keeps the local model loaded between calls. |
| `API_URL` | `https://api.openai.com/v1/chat/completions` | OpenAI-compatible chat completions endpoint (demo backup). |
| `API_KEY` | *(empty)* | Bearer token for `LLM_PROVIDER=api`. |
| `API_MODEL` | *(empty)* | Model name for `LLM_PROVIDER=api` (e.g. `gemini-3.5-flash-lite`). |

## State machine rules (`brain/state.py`)

`BrainEngine` is a pure in-memory state machine keyed by `identity_id` (with `session_id -> identity_id` lookup preserved via `get_session(session_id)`):

- **Cross-door continuity:** Web and SSH sessions sharing an `identity_id` share one state, `doors_seen`, and profile (`domain="both"`).
- **Pre-session buffering:** `event_labelled` events with an `identity_id` and `session_id=None` (such as `GET /.env`) are buffered until a session attaches to that identity; no stream message is emitted until a `session_id` exists. Events with no `identity_id` are ignored (except `honeytoken_used` resolved via `_tokens`).
- **Honeytoken callbacks:** `honeytoken_planted` populates a bounded `_tokens` map (`token_id -> (session_id, identity_id)`). `honeytoken_used` (which arrives from `observability/callback.py` with `session_id=None, identity_id=None`) resolves through `_tokens`, drops unknown scanner IDs, deduplicates by `event_id`, ensures a profile exists, and triggers one immediate `propose_action` bypass if not yet flagged for SOC.
- **Unlabelled events:** Up to `5` unlabelled events per identity run `reason_unlabelled`. Non-`unknown`, non-fallback guesses are saved in `unlabelled_guesses` and passed to `profile_update` as advisory context.
- **Profiling & adaptation:**
  - First profile runs at `3` labelled events or early when a known goal reaches rule confidence `>= 0.80`; re-profiles every `+2` labelled events.
  - Action proposals run when `goal != "unknown"` and `confidence >= 0.60`, capped at `6` actions per identity with a `2`-event cooldown tracked across attempts (including LLM-down and suppressed duplicate proposals) and back-to-back `(action, artifact_type)` deduplication.
- **Bounds & eviction:** Default caps keep memory bounded (`256` active identities LRU, `200` retained `labelled_events` while tracking `total_labelled_events`, `2000` `seen_source_ids`, `1024` tracked tokens/callback IDs). An identity is evicted on `session_ended` once its last active session closes.

## Consumer & HTTP behavior (`brain/service.py`, `brain/api.py`)

- **Redis consumer (`GROUP="brain"` on `events`):** Creates the group with `mkstream=True`, drains pending messages on startup, publishes `ProfileMessage` JSON to `profiles` and `ActionMessage` JSON to `actions` (single `"data"` field), and calls `XACK` per message after handling while checking `stop()`.
- **Fault tolerance:** Uses `5.0 s` Redis connect/socket timeouts, closes clients cleanly in `finally`, catches both `redis.RedisError` and unexpected exceptions with a `2 s` retry backoff, and tracks `consumer_alive` + `redis_ok`.
- **HTTP endpoints (port `8100`):**
  - `GET /health` returns `200 {"status": "ok", ...}` when healthy or `503 {"status": "unhealthy", ...}` when the consumer thread is dead or Redis is unreachable (consumed by `edge/brain_guard.py`).
  - `POST /generate-artifact` validates `login_user` (`deploy`, `admin`, or `backup`), strips host-side `identity_id`, `container_id`, and `table_max_pks` from `world_state_slice`, and delegates to `run_generate_artifact()`. See [BRAIN.md](BRAIN.md#http-endpoints-brainapi-brainservice-port-8100) for exact request/response schemas.
