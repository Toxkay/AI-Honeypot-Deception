# Semester 2 AI Plan: Task-Specialized Hybrid Brain

> **Status:** Discussion Draft (for team review with A, B, C, and D)
> **Owner:** E (Brain)
> **Semester 1 freeze:** Nothing changes before the **Jan 11** Semester 1 freeze. `qwen3:8b` via Ollama, `gemini-3.5-flash-lite` as the API backup, and deterministic fallbacks remain the Semester 1 deliverable.

---

## 1. Why Change in Semester 2?

Running all five Brain tasks through one general-purpose 4B/8B model on an 8 GB GPU works for Semester 1, but our benchmarks show clear limits. Splitting tasks by model type solves the remaining problems without breaking the rest of the system.

### Measured Semester 1 Baseline (`brain/docs/MODEL_TESTING.md` Sections 5–7)

Tested on **RTX 4060 8 GB**, Ollama `0.40.26`, `num_ctx=8192`, `think=false`:

| Metric | `qwen3:4b` | `qwen3:8b` |
| --- | --- | --- |
| VRAM (`100% GPU`, `num_ctx=8192`) | `3.60 GiB` | `5.76 GiB` |
| Classifier throughput | `69.6–77.7 tok/s` | `45.4–47.7 tok/s` |
| Artifact generation throughput | `55.9–63.2 tok/s` | `40.5–41.3 tok/s` |
| Cold load time (from disk) | — | `51.1 s` |
| Rounds 1–2 stress score (40 identical tests) | `27/40` | `31/40` |

**Already fixed in Semester 1:**
- `F-05`: Blank/whitespace inputs now skip inference (`0` LLM calls).
- `F-04`: Oversized untrusted data uses valid, newest-first JSON truncation.
- `F-03`: Artifact prompts are capped at `19,500` chars so `num_ctx=8192` does not overflow.

**Unresolved issues motivating Semester 2:**

| ID | Severity | Issue | Measured impact |
| --- | --- | --- | --- |
| `F-01` | High (Security) | `soc_summary` prompt injection | `qwen3:8b` hijacked `4/4` (`severity="low"`, `goal="unknown"`, `headline="PWNED_SOC_DASHBOARD"`). |
| `F-02` | High (Security) | `profile_update` prompt injection | Confidence pushed to `0.01` (`3/4` on 8B, `1/4` on 4B), winning `min(rule_score, llm_score)` and causing adaptation DoS. |
| `M-01` | High (Model limit) | `plant_honeytoken` formatting | `0/8` placed `{{HONEYTOKEN}}` across credential types on both 4B and 8B at ~`5,650` prompt tokens (`T11–T13` fell back; `T14` `ops_script` + `callback_url` returned `skipped`). |
| `P-01` | Medium (Hardware) | Single-GPU Ollama FIFO queue | `OLLAMA_NUM_PARALLEL=1` (`7.4–9.4 ms` Python overhead). On 8B (`~1.48 s/call`), 3+ concurrent uncached classifiers or 1 `generate_artifact` + classifiers hit the `4.0 s` timeout and degrade to `rule_only`. |

*Note: `F-01` and `F-02` also need a dedicated security pass on the current LLM path regardless of Semester 2 model swaps.*

---

## 2. Core Proposal: Task-Specialized Hybrid Brain

Instead of asking one 8B LLM to classify, decide, format strict secrets, and summarize untrusted logs, give each task the right model class. Move fast structured tasks to CPU and keep the 8 GB GPU strictly for text/file generation.

| Task | Proposed Semester 2 Model | Device | Training / Source Data | Solves |
| --- | --- | --- | --- | --- |
| `profile_update` | Fine-tuned encoder SLM (`CySecBERT` / `SecBERT` / `ModernBERT-base`, ~110M) vs. from-scratch Char+Word 1D-CNN/BiGRU + MLP | CPU | Cowrie SSH logs, MITRE ATT&CK / Atomic Red Team / Caldera commands, CSIC-2010 / OWASP web payloads, Vessara synthetic sessions | `F-02` (prompt-injection immune), `P-01` (offloads GPU) |
| `reason_unlabelled` | Same CPU encoder or dedicated command classifier head | CPU | Same public + synthetic command/payload corpus with MITRE/goal labels | `P-01` (offloads GPU), calibrated confidence |
| `propose_action` | Supervised MLP / XGBoost baseline, or RL Contextual Bandit (LinUCB / Thompson Sampling, like Q-Cowrie over deception actions) | CPU | Structured session vectors (`profile`, `actions_taken`, `honeytoken_triggered`, `doors_seen`, `confidence`) + Phase 6 engagement reward | `P-01` (sub-ms target, offloads GPU), adaptive optimization |
| `generate_artifact` | Slot-filling (+ optional GBNF grammar) and/or QLoRA 4-bit distilled SLM (`qwen2.5-coder:7b` or `qwen3:4b`/`8b`) | 8 GB GPU | ~500–2,000 teacher-generated Vessara artifacts filtered 100% through `decoy/injector/validator.py` | `M-01` (`{{HONEYTOKEN}}` & key format compliance), faster GPU path |
| `soc_summary` | Strict attacker-text isolation + template-grounded fields, rendered with the GPU SLM (or deterministic template) | 8 GB GPU / CPU | Grounded facts from `events` + `profile` + `actions` (no raw attacker commands inside instruction context) | `F-01` (prevents dashboard hijack) |

All expected latencies, VRAM numbers, and pass rates for the Semester 2 models above are **targets to be measured** in Phases 5–6, not claimed results.

---

## 3. Four Workstreams to Discuss

### Workstream A: Zero-code local model & KV-cache sweep
Fastest baseline check before training anything.
- Test Ollama runtime flags: `OLLAMA_FLASH_ATTENTION=1` and `OLLAMA_KV_CACHE_TYPE=q8_0` to cut KV-cache VRAM.
- Benchmark non-thinking-trained and differently quantized candidates on the exact same stress suite:
  - `qwen2.5:7b` and `qwen2.5-coder:7b`
  - Quantized 12B–14B: `gemma3:12b-q3_K_M`, `qwen2.5:14b-iq3_m`
  - Small MoE: `qwen3:30b-a3b` (only if host system RAM permits)
  - Hosted API baseline: `gemini-3.5-flash-lite` (`api` provider)

### Workstream B: CPU-trained classifiers (`profile_update` & `reason_unlabelled`)
- Compare two tracks on a clean train/val/test split:
  1. **Fine-tuned encoder SLM:** `CySecBERT`, `SecBERT`, or `ModernBERT-base` (~110M params).
  2. **From-scratch NN:** Char+Word 1D-CNN or BiGRU + tabular MLP.
- Data sources: Cowrie SSH logs, MITRE ATT&CK / Atomic Red Team / Caldera commands, CSIC-2010 / OWASP web payloads, and Vessara synthetic sessions.
- Why it helps: immune to instruction-style prompt injection (`F-02`), outputs calibrated probabilities, and removes classifier traffic from the single-GPU Ollama queue (`P-01`).

### Workstream C: Structured decision policy (`propose_action`)
- Replace zero-shot LLM action selection with a small policy over structured state vectors (`profile`, `actions_taken`, `honeytoken_triggered`, `doors_seen`, `confidence`).
- Start with a simple supervised MLP / XGBoost baseline trained on deterministic rules + synthetic scenarios.
- Optional upgrade in Phase 6: Contextual Bandit (LinUCB / Thompson Sampling) optimizing measured engagement reward (similar to Q-Cowrie, but over file/honeytoken actions instead of shell responses).

### Workstream D: Constrained & distilled generation (`generate_artifact` & `soc_summary`)
- **Track D1 — Structured slot-filling (fastest win, zero training):** The LLM fills only semantic slots (filenames, realistic comments, service names, invoice descriptions). Python renders the exact INI/CSV/bash syntax, places `{{HONEYTOKEN}}`, and generates valid `VSLK` / `vsk_live_` key formats. Optionally add `llama.cpp` GBNF grammar-constrained decoding. Targets raising `M-01` compliance from `0/8` without relying on the model for formatting.
- **Track D2 — QLoRA 4-bit distillation (strongest thesis contribution):** Fine-tune `qwen2.5-coder:7b` or `qwen3:4b`/`8b` with QLoRA (Unsloth / PEFT on RTX 4060 or Colab T4) on ~500–2,000 teacher-generated Vessara artifacts filtered 100% through C's `decoy/injector/validator.py`.
- **`soc_summary` hardening (`F-01`):** Ground summary fields (`severity`, `goal`, `headline`) deterministically from validated state/events so untrusted attacker strings can never rewrite them.

---

## 4. Zero-Breakage Integration Contract

Teammates do **not** need to change their services, schemas, or streams.

These interfaces stay unchanged:
- `brain/contracts.py` v0.2 Pydantic contracts
- Redis Streams: `events` (in), `profiles` (out), `actions` (out)
- HTTP endpoints on `brain.service`: `GET /health` and `POST /generate-artifact`

All Semester 2 experiments swap models behind `brain/tasks.py` and `brain/llm.py` using provider/config switches, keeping the existing fallbacks intact.

---

## 5. Phase Alignment (Phases 5–8) & Thesis Ablation Matrix

| Phase | Target window | Brain focus |
| --- | --- | --- |
| Phase 5 | Feb–Mar | Workstream A (model/KV sweep), Track D1 (slot-filling + `soc_summary` grounding), dataset build, Workstream B (CPU classifiers) |
| Phase 6 | Mar–Apr | 3-arm A/B experiment (adaptive vs. static vs. untailored extra content), ablation table below, optional Track D2 (QLoRA) & Workstream C (Bandit) |
| Phase 7 | Apr–May | Extensions, model-size comparison, robustness re-tests |
| Phase 8 | June | Thesis write-up & defense |

### Proposed Thesis Ablation Matrix

All cells will be measured in Phases 5–6 on identical held-out sets and stress prompts.

| Variant | F1 / macro-F1 | Injection robustness (`F-01`/`F-02`) | Validator pass rate (`M-01`) | Latency | VRAM | A/B engagement |
| --- | --- | --- | --- | --- | --- | --- |
| Rules-only | TBD | TBD | TBD | TBD | TBD | TBD |
| From-scratch NN | TBD | TBD | N/A | TBD | TBD | TBD |
| Fine-tuned `CySecBERT` | TBD | TBD | N/A | TBD | TBD | TBD |
| Zero-shot `qwen3:4b` / `qwen3:8b` | TBD | Semester 1 baseline | Semester 1 baseline | Semester 1 baseline | Semester 1 baseline | TBD |
| Slot-filled / QLoRA SLM | TBD | TBD | TBD | TBD | TBD | TBD |
| Hosted API (`gemini-3.5-flash-lite`) | TBD | TBD | TBD | TBD | N/A | TBD |

---

## 6. Discussion Points & Open Questions for Teammates

### Coordination by Role

- **A (Edge / Registry):** Nothing changes in `edge/` or `registry/`. Helpful in Phase 5: keep bot-tagged session flags consistent so bot traffic does not leak into our classifier training/eval splits.
- **B (Controller / Deploy):** Nothing changes in `controller/`. Helpful in Phase 5: confirm CPU/RAM headroom for small CPU classifiers and whether Ollama compose can pass `OLLAMA_FLASH_ATTENTION=1` and `OLLAMA_KV_CACHE_TYPE=q8_0`.
- **C (Decoy / Universe / Injector):** Nothing changes in `POST /generate-artifact` or `decoy/`. Helpful in Phase 5: confirm the Universe freeze window and whether `decoy/injector/validator.py` can be imported offline as our corpus filter, plus quick sign-off on any slot-fill template fields (still producing the exact same `GeneratedArtifact` output).
- **D (Events / Rules / Eval):** Nothing changes in `common/` or `observability/`. Helpful in Phase 5–6: agree on an independent labeled eval set (avoiding label leakage from `rules.py`) and how Brain variants plug into the 3-arm A/B engagement harness.

### Decisions to Agree On in Our Meeting

1. **Priority order:** Agree to start Semester 2 with Workstream A (model sweep) + Track D1 (slot-filling) + Workstream B (CPU classifiers) before investing time in QLoRA or a Bandit?
2. **Corpus & freeze timing:** When can we treat `decoy/universe/` and `decoy/injector/validator.py` as stable enough to generate and filter the ~500–2,000 artifact dataset?
3. **Training compute:** Will we run QLoRA/encoder fine-tuning locally on the RTX 4060 8 GB, or use free/student Colab T4 GPUs for larger teacher/distillation runs?
4. **Evaluation scope:** Which 3–4 variants from the ablation matrix are realistic to run across all Phase 6 A/B arms (30–50 runs per attacker type per arm)?
