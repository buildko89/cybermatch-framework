# CyberMatch Framework

**CyberMatch v2.0.0** · [日本語README](README_JP.md) · [Documentation index](docs/README.md)

## Documentation to follow (step by step)

The guides under `docs/` are written in Japanese and numbered in reading order.

| Step | When | Read |
|---:|---|---|
| 00 | Install and verify the environment (prerequisites, install options, upgrading from 1.x) | [docs/00_installation.md](docs/00_installation.md) |
| 01 | First run: set up, run the evaluation menu, read the summary (about 15 minutes) | [docs/01_quickstart.md](docs/01_quickstart.md) |
| 02 | Choose what to evaluate and learn how to read each report | [docs/02_evaluation_menu.md](docs/02_evaluation_menu.md) |
| 03 | External telemetry, HITL pilot, and LLM explanation comparisons | [docs/03_external_evaluation_guide.md](docs/03_external_evaluation_guide.md) |
| 04 | Agentic security model and metrics | [docs/04_agentic_security.md](docs/04_agentic_security.md) |
| 05 | Architecture and evidence flow | [docs/05_architecture.md](docs/05_architecture.md) |
| 06 | Public API and migration from 1.x | [docs/06_public_api.md](docs/06_public_api.md) |
| 07 | Dependencies, extras, and lock policy | [docs/07_dependency_policy.md](docs/07_dependency_policy.md) |
| 08 | Glossary | [docs/08_glossary.md](docs/08_glossary.md) |
| 09 | C0: scoped response contracts, lifecycle, and evidence | [docs/09_scoped_response_guide.md](docs/09_scoped_response_guide.md) |
| 10 | CTI/Skills implementation status and acceptance criteria (T1–T4, S1–S4b) | [docs/10_cti_skills_implementation_plan.md](docs/10_cti_skills_implementation_plan.md) |
| 11 | T2: CTI/ASM correlation, hypotheses, budgets, and finding traces | [docs/11_cti_asm_context_hunting_guide.md](docs/11_cti_asm_context_hunting_guide.md) |
| 12 | T3: four-mode closed-loop active defense evaluation | [docs/12_active_defense_closed_loop_evaluation_guide.md](docs/12_active_defense_closed_loop_evaluation_guide.md) |
| 13 | T4a/T4b: tokenized replay and optional shadow integration | [docs/13_tokenized_replay_and_optional_integration_guide.md](docs/13_tokenized_replay_and_optional_integration_guide.md) |
| 14 | Future F1–F3: readiness gates before external CTI/ASM acquisition | [docs/14_external_cti_asm_acquisition_readiness.md](docs/14_external_cti_asm_acquisition_readiness.md) |
| 15 | S1–S3: native Skills loading, selection, summary inspection, and mock tools | [docs/15_native_agent_skills_evaluation_guide.md](docs/15_native_agent_skills_evaluation_guide.md) |
| 16 | S4b: external Skills license/hash review and No-Egress worker | [docs/16_external_agent_skills_s4b_guide.md](docs/16_external_agent_skills_s4b_guide.md) |
| 17 | Local Qwen/Gemma hybrid 5W1H triage | [docs/17_local_slm_triage_pipeline_guide.md](docs/17_local_slm_triage_pipeline_guide.md) |
| 18 | Phase 0–4: machine-tempo defense, honey-patching, and PSIRT handoff | [docs/18_machine_tempo_active_defense_guide.md](docs/18_machine_tempo_active_defense_guide.md) |

Supplementary workflows: [GUI demos](scenarios/demos/README.md), [pilot intake and approval](pilots/phase3/PILOT_INTAKE_TEMPLATE.md), and [OR-4 blind human review](docs/procedures/or4_blind_human_review_20260915.md).

CyberMatch is a cyber decision-making simulator that reproduces attacker decision processes and enables comparative evaluation of defense strategies and security products.

It is designed for research and evaluation questions that are difficult to answer with technique replay alone:

- Did the defense change attacker mission success?
- Did deception alter attacker belief, confidence, trust, or path choice?
- Did coalition coordination cost reduce attacker effectiveness?
- Which product profile is effective against which attacker mission?

## What is CyberMatch?

CyberMatch evaluates attacker-defender interaction as a repeatable campaign. It does not only measure whether a detection fired or whether a known technique was replayed. It measures whether the defender changed what the attacker believed, chose, trusted, avoided, or abandoned.

Core capabilities:

- **Defense Neutralization & Decision Neutralization**
- **Adaptive and rational attacker validation**
- **Intelligence-driven active defense**
- **Coalition, counter-deception, awareness, and hunting**
- **Product interface, product profiles, and mission-aware product evaluation**
- **Scenario import, catalog, topology, and standard benchmark foundations**
- **Attacker decision model foundation from intent through decision graph**
- **Auditable threat hunting with external telemetry and model plugins**
- **Agentic security evaluation with containment and threat-intelligence integrity checks**
- **Analysis-guided semantic fuzzing with deterministic replay and external SUT adapters**
- **Machine-tempo active defense and honey-patching (Phase 0–4)**: hybrid local-SLM triage, scoped lab mitigation, shadow replay, bounded automation, and adaptive-attacker deception comparisons.
- **Zero Trust and MFA resilience (Phase 5)**: cumulative CISA five-pillar maturity, NIST SP 800-207 reference mapping, and SIM-swap / push-fatigue / AiTM scenarios.
- **Secure coding (Phase 6)**: Python AST heuristics mapped to OWASP ASVS 4.0.3 and potential Cyber Kill Chain interruption phases.
- **GenAI security and business risk (Phase 7)**: prompt-injection, secret/PII leakage, and textual Deepfake BEC warning-sign screening.
- **Backup resilience (Phase 8)**: ransomware backup-destruction scenarios, 3-2-1-1-0 checks, and modeled worst-case RPO/RTO.
- **Aerospace / satellite CPS policy gates (Phase 9)**: avionics domain boundaries, satellite command checks, GNSS/INS fallback, and ADS-B ghost-track filtering.
- **Scoped response, CTI/ASM hypothesis-driven hunting, and Agent Skills evaluation (C0, T1–T4, S1–S4b)**: versioned contracts, replay evidence, approved recipe bindings, and external package review.

## Core Concepts

- **Intent**: high-level attacker purpose such as financial gain, espionage, disruption, or long-term presence.
- **Mission**: attacker objective such as profit, achievement, persistence, or critical asset hunting.
- **Target**: asset or relationship class the attacker focuses on, such as identity infrastructure, cloud control plane, backup system, or trust relationship.
- **Strategy**: target-specific operational approach used to pursue the mission.
- **Belief**: what the attacker or defender thinks is true about assets, paths, state, or mission.
- **State**: inferred campaign context used for policy selection and outcome analysis.
- **Trust**: whether attackers continue to rely on nodes, credentials, paths, or partners.
- **Deception**: decoys, fake assets, fake paths, intent masking, and misleading signals.
- **Coalition**: multiple attackers with handoff, coordination cost, information loss, and trust degradation.
- **Counter-Deception**: defender manipulation of attacker perception rather than passive filtering.
- **Awareness and Hunting**: attackers that recognize and actively search for deception.

## CyberMatch Decision Model

CyberMatch organizes the attacker decision model as:

```text
Intent
  -> Mission
  -> Target
  -> Strategy
  -> Behavior
  -> Archetype
```

This model is analysis-only. It does not add runtime delegation, defense concept execution, RL, LLMs, external APIs, or new attacker/defender logic.

## Product Evaluation

CyberMatch serves as a security product evaluation framework without connecting to real products, external APIs, RL, or LLMs.

Implemented product evaluation layers:

- **Product Plugin Interface**: compares product categories such as IDS, IPS, honeypot, deception, and XDR.
- **Product Profile Import**: loads lightweight JSON product profiles from `profiles/products/`.
- **Mission-Aware Product Evaluation**: evaluates product profile effectiveness by attacker mission.

The goal is not to declare a single strongest product. The goal is to understand which defensive capability changes which attacker decision outcome under which mission.

Sample product profiles:

- `profiles/products/sample_ids.json`
- `profiles/products/sample_ips.json`
- `profiles/products/sample_honeypot.json`
- `profiles/products/sample_deception.json`
- `profiles/products/sample_xdr.json`

Representative output directories:

- `output/phase61_product_interface/`
- `output/phase62_product_profiles/`
- `output/phase63_mission_products/`

`output/` is intentionally ignored by git; regenerate artifacts from the evaluation runners when needed.

## Setup & GUI Dashboard (Quick Start)

CyberMatch consists of a Python-based simulation engine and a visual Streamlit GUI dashboard for comparing results.

### 1. Environment Setup

Install the full local application in a Python 3.14 environment (Linux/macOS: 3.12 or later also works):

```bash
python -m venv .venv
# On Windows
.\.venv\Scripts\Activate.ps1
# On Linux / macOS
source .venv/bin/activate

python -m pip install -r requirements-dev.lock
python -m pip install --no-deps -e .
```

The default install (`python -m pip install -e .`) contains only the simulation
core. The `hunting` extra adds optional scikit-learn models, `ui` adds the
Streamlit dashboard, and `dev` adds test/build/lock tooling. Exact runtime
versions are available through `python -m pip install -r requirements.txt`.
See [docs/07_dependency_policy.md](docs/07_dependency_policy.md) for dependency and lock rules.

Run the curated fast lane to ensure your environment is set up correctly. It
has a 60-second timeout and covers core imports, Agentic Security, Threat
Hunting, and fuzzing contracts:

```bash
python scripts/run_tests.py --smoke   # about 20 seconds
python scripts/run_tests.py --fast    # every test except slow end-to-end runs, about 90 seconds
python scripts/run_tests.py --full    # complete suite, about 18 minutes (CI runs it nightly)
```

### 2. Run the Evaluation Menu

`scripts/evaluate.py` runs named evaluation lanes. Each run writes to its own
`output/evaluations/<run-id>/` directory, writes and verifies an Evidence
Bundle for every lane that produces output, and writes an
`EVALUATION_SUMMARY.md` that lists the report to read first for every lane.

```bash
python scripts/evaluate.py --list        # show lanes and presets
python scripts/evaluate.py quickstart    # check + replay + product with one seed (about 1.5 minutes)
python scripts/evaluate.py all           # every lane; product/standard use seeds 0-4 (about 7 minutes)
python scripts/evaluate.py product --seeds 0   # fastest, no confidence intervals
```

With two or more seeds, the product and standard lanes add a
`SEED_ROBUSTNESS_REPORT.md` with 95% confidence intervals and how often each
candidate ranks first.

Lanes: `check`, `replay`, `product`, `standard`, `hunting`, `agentic`,
`resilience`, and `fuzzing`. See [docs/02_evaluation_menu.md](docs/02_evaluation_menu.md)
(Japanese) for what each lane answers and how to read its output.

### 3. How to Start the GUI Dashboard

You can use the built-in Streamlit dashboard to run evaluations and visualize the results.

```bash
streamlit run apps/streamlit_app.py
```

Once running, your terminal will display a URL (usually `http://localhost:8501`). Open this URL in your web browser.

**Using the Dashboard:**
- Use the sidebar to switch between **English** and **Japanese**.
- **Scenario**: View and load evaluation conditions (JSON).
- **Products**: Inspect the defense product profiles to be compared.
- **Run**: Execute the simulations based on your selected scenario and products.
- **Results**: View detailed metrics, mission-aware effectiveness heatmaps, and download generated reports.
- **Threat Hunting**: Review the 18-case hunting benchmark, tune auditable recipe parameters, inspect evidence timelines, and export H1/H2 artifacts without feeding truth labels back into the detector.
  External CSV/JSONL telemetry can be mapped explicitly, and optional K-Means or Isolation Forest detectors preserve training IDs, feature/preprocessing hashes, seed, threshold, and model provenance.
  Opt-in closed-loop scenarios under `scenarios/threat_hunting/threat_hunt_*.json` compare open/closed feedback on identical seeds and report separate attacker-stealth and decision-neutralization lifts. Run one with `python scripts/run_scenario.py scenarios/threat_hunting/threat_hunt_c2_jitter.json`.
- **Agentic Security**: Replay synthetic autonomous boundary-escape timelines through auditable hunting recipes and next-step containment actions. A separate threat-intelligence integrity gate evaluates advisory provenance, corroboration, code-reference consistency, PoC reproduction, and correction latency without exposing ground-truth labels to the gate.

## Command-Line Execution (Representative Experiments)

> **Note (2.0.0)**: The implementation package was renamed from `src.cybermatch` to `cybermatch`, and the repository root no longer contains Python modules. The former root modules now live under `cybermatch/` (`loaders/`, `decision_model/`, `evaluation/runner.py`, ...); `from cybermatch import CyberDefenseSimulator` and the other 1.x names keep working. Command-line scripts are unchanged. See the migration table in [docs/06_public_api.md](docs/06_public_api.md#3-1x-からの移行200-の破壊的変更).

### Active Defense Evaluation
Evaluate intelligence-driven active defense:
```bash
python scripts/run_phase4.py --quick
```

### Coalition & Counter-Deception Evaluation
Evaluate coalition, counter-deception, awareness, and hunting:
```bash
python scripts/run_tests.py --phase phase5
```

### Mission-Aware Product Evaluation
Evaluate product profile effectiveness by attacker mission from the CLI:
```bash
python scripts/run_scenario.py scenarios/mission_product_eval_basic.json
# Keep earlier results by choosing a new output directory:
python scripts/run_scenario.py scenarios/demos/demo_vendor_comparison.json --output-dir output/demo-vendor-001
```

### Scenario Catalog & Benchmark Suite
Run cross-evaluations using reproducible JSON benchmarks (Scenario x Mission x Product).

List built-in scenarios:
```bash
python scripts/run_scenario.py --list
```
Run the standard CyberMatch benchmark suite (the evaluation menu first
regenerates the full Phase6.3 baseline it depends on):
```bash
python scripts/evaluate.py standard
```

### Agentic Security Evaluation

Run the reproducible trust-boundary, open/closed containment, layered-defense failure, reward-hacking, and threat-intelligence integrity benchmark without connecting an external LLM:

```bash
python scripts/run_scenario.py benchmarks/cybermatch_agentic_security_v1.json
```

See [docs/04_agentic_security.md](docs/04_agentic_security.md) for the topology, failure-domain, learning, event, action, and metric contracts.

Run the v2 flagship protocol with five paired seeds, six defense modes,
confidence intervals, paired effect sizes, sensitivity analysis, independence
checks, and a hash-verified Evidence Bundle:

```bash
cybermatch-agentic-benchmark --output-dir output/agentic-resilience-v2
```

The scenario hypotheses and falsification criteria are versioned in
`protocols/agentic/flagship_v2.json`. Results are synthetic evidence and must
not be interpreted as product certification.

### Analysis-Guided Fuzzing

CyberMatch uses missions, decision paths, observable `HuntEvent` telemetry, and threat-hunting evaluations to generate reproducible semantic fuzzing cases for detection and correlation logic. It does not generate real exploits or weaponized payloads.

Validate a campaign definition without executing it:

```bash
python scripts/run_fuzzing.py --validate fuzzing/campaigns/threat_hunting_mvp_v1.json
```

Run the 20-case MVP campaign:

```bash
python scripts/run_fuzzing.py fuzzing/campaigns/threat_hunting_mvp_v1.json
```

Run a short smoke campaign with an explicit output directory:

```bash
python scripts/run_fuzzing.py fuzzing/campaigns/threat_hunting_mvp_v1.json --max-cases 3 --output-dir output/fuzzing/mvp_smoke
```

Replay a saved corpus case:

```bash
python scripts/run_fuzzing.py --replay output/fuzzing/<campaign-id>/corpus/<case-id>
```

Inputs are restricted to repository-relative paths, and existing output directories are never overwritten. Only observable events are passed to the system under test (SUT); ground truth remains isolated in the oracle. Each mutant is compared with an unmodified control, so pre-existing false negatives or false positives are not reported as new regressions. Every case records its seed, mutation trace, target and oracle versions, and SHA-256 hashes. Minimized counterexamples and portable replay commands are referenced by a common `evidence_bundle.json`. The framework does not generate raw packets, low-level payloads, or real exploits.

The FZ5 closed-loop/topology campaign sends the same potential event sequence to open-loop and closed-loop targets while mutating feedback delay, topology paths, and defense failure domains:

```bash
python scripts/run_fuzzing.py --validate fuzzing/campaigns/threat_hunting_fz5_closed_loop_v1.json
python scripts/run_fuzzing.py fuzzing/campaigns/threat_hunting_fz5_closed_loop_v1.json
```

Feedback is not applied to the open-loop target. Only the closed-loop target applies future-effective defender actions derived from observed findings. Detection accuracy is evaluated on the open-loop target; forbidden boundary crossings, prevented event count, and post-alert blast radius are evaluated by closed-loop containment oracles. A metamorphic oracle verifies that both modes use matching input hashes, event counts, and mutation profiles.

The FZ6 external SUT adapter uses a versioned field mapping to serialize observable events as JSONL or CSV and normalize external findings into the CyberMatch format. The mock campaign exercises the complete adapter path without network access or external processes:

```bash
python scripts/run_fuzzing.py --validate fuzzing/campaigns/threat_hunting_fz6_external_mock_v1.json
python scripts/run_fuzzing.py fuzzing/campaigns/threat_hunting_fz6_external_mock_v1.json
```

The `command` transport for real processes is disabled by default. Enabling it requires all of the following: `allow_external_execution: true` in the campaign, a repository-local allowlist, an exact allowlisted command ID, an absolute executable path, and `CYBERMATCH_ALLOW_EXTERNAL_SUT=1` at runtime. It never invokes a shell and enforces timeout, rate, response-size, and retry limits. Do not store credentials or production endpoints in an allowlist. External environment failures are classified as `infrastructure_error` or `inconclusive`, not as product detection failures.

### External validity replay

Phase 3 adds a transport-neutral external SUT contract and versioned telemetry mappings for CyberMatch JSONL, OpenTelemetry logs, OCSF, and ECS. Run the bundled anonymized OCSF replay through the same threat-hunting recipe and evaluator used for synthetic evidence:

```powershell
python scripts/run_external_replay.py `
  --source replays/anonymized/ocsf_boundary_escape_v1.jsonl `
  --mapping mappings/telemetry/ocsf_security_finding_v1.json `
  --recipe recipes/threat_hunting/agentic_boundary_pressure_v1.json `
  --ground-truth replays/anonymized/ocsf_boundary_escape_v1.ground_truth.json `
  --synthetic-reference replays/synthetic_reference/agentic_boundary_pressure_v1.json `
  --output output/phase3_external_validity `
  --campaign-id phase3-anonymized-replay `
  --scenario-id agentic-boundary-pressure-external
```

The output records the source, mapping, recipe, and evaluator provenance and hashes, a synthetic-to-replay domain-gap comparison, and a verified Evidence Bundle. Results are explicitly classified as `synthetic-only`, `replay-backed`, or `external-sut-backed`; the bundled reference adapter cannot claim `external-sut-backed` evidence.

Run the Human-in-the-Loop pilot UI:

```powershell
streamlit run apps/pilot_web.py
```

The pilot requires explicit human approval before execution. Its LLM boundary consumes only a hash-verified, sanitized Result View; metrics and evidence validity remain deterministic CyberMatch responsibilities.

The UI uses the deterministic offline explanation by default. To opt into the approved Orca Router configuration operationally, set `CYBERMATCH_PILOT_LLM_CONFIG` to the repository-relative config path and provide the API key only through `ORCAROUTER_API_KEY` before starting the UI:

```powershell
$env:CYBERMATCH_PILOT_LLM_CONFIG = "configs/pilot/orcarouter.example.json"
$env:ORCAROUTER_API_KEY = Read-Host -MaskInput "Orca Router API key"
streamlit run apps/pilot_web.py
```

Provider, answer-schema, or grounding failure automatically falls back to the deterministic explanation and records a non-sensitive `failure_class` in the versioned LLM audit. HTTP retries are bounded by configuration and limited to 408, 429, and 5xx responses.

The `allowed_resolved_models` list is mandatory and fail-closed. Refresh it from a human-reviewed free-model catalog snapshot before a live pilot. If Orca resolves `orcarouter/free` to a model outside that list, CyberMatch rejects the answer and displays the deterministic fallback.

#### LOCAL-1: Qwen2.5 model setup

LOCAL-1 uses only the pinned `Qwen2.5-1.5B-Instruct Q4_K_M` GGUF. Llama-family models are not part of this stage. Model files are local assets excluded from Git and are installed at `models/local_llm/qwen2.5-1.5b-instruct-q4_k_m.gguf`.

Install from an existing local copy without network access:

```powershell
python scripts/setup_qwen25.py `
  --source D:\path\to\qwen2.5-1.5b-instruct-q4_k_m.gguf `
  --smoke-test
```

Or explicitly download the pinned model:

```powershell
python scripts/setup_qwen25.py --download --smoke-test
```

Verify an existing installation at any time:

```powershell
python scripts/setup_qwen25.py --smoke-test
```

The setup command accepts no arbitrary download URL. It checks the exact byte size and SHA-256 before atomically placing the model. The optional smoke test requires `llama-cpp-python`, installable with `pip install -e ".[local-llm]"`.

#### OR-4 shadow evaluation

Orca credentials are managed only in the repository-local `.env`, which is excluded from Git. Copy `.env.example` to `.env` and populate `ORCAROUTER_API_KEY` only when the Orca comparison is ready for explicit review. Existing process environment values take precedence.

Run three internal comparisons against an existing `pilot_result.json`:

```powershell
python scripts/run_pilot_shadow.py `
  --pilot-result output/pilot/<run-id>/pilot_result.json `
  --output output/pilot/shadow/<run-id> `
  --runs 3
```

The runner always evaluates the deterministic template and installed Qwen2.5 model. Orca is included only when both the `.env` key and approved operational config are present; otherwise it is recorded as `not_run`. Generated answers stay in the internal shadow artifact with `pending_blind_review` status and are not displayed in the pilot UI.

### Topology Evaluation
Evaluate how different enterprise network topologies impact attacker choices:
```bash
python -c "from cybermatch.evaluation.runner import run_phase84_topology_evaluation; run_phase84_topology_evaluation()"
```

## Defense & CPS Evaluation Suite

These modules provide deterministic heuristics, synthetic benchmarks, and isolated lab experiments. Scores and model assumptions are research evidence, not official CISA/NIST/OWASP certification, production effectiveness guarantees, legal compliance determinations, or flight/safety certification. Optional SLM summaries do not replace deterministic evidence checks.

Phase 0–9 below identifies this defense suite; legacy runners such as `scripts/run_phase4.py` and `scripts/run_tests.py --phase phase5` belong to earlier simulation milestones.

### Machine-Tempo Active Defense & Honey-Patching (Phase 0–4)

| Phase | Implementation / primary API | Behavior |
|---|---|---|
| 0 | [`triage_pipeline.py`](cybermatch/pilot/triage_pipeline.py): `extract_context`, `TriagePipeline.run_triage`; [`scoped-mitigation.schema.json`](cybermatch/schemas/scoped-mitigation.schema.json) | Deterministic approval/operation/state differencing and 5W1H reports; optional Qwen/Gemma gateway, deterministic template by default. Fail-Safe: unknown evidence stays `unknown`; gateway errors/incomplete responses fall back. Approved maintenance is recognized; the Shadow evaluator supports ticket-based maintenance exceptions (zero-override protection in replay). |
| 1 | [`proxy_gateway.py`](cybermatch/defense/proxy_gateway.py): `LabProxyGateway`; [`proxy_adapter.py`](cybermatch/defense/proxy_adapter.py): `ProxyEnforcementAdapter.apply_mitigation` | Loopback lab proxy, required bounded TTL, root-wide scope rejection (`/`, `/*`), revision/kill-switch gates, Read-Back scope/action checks, independent attack/business probes, and rollback. |
| 2 | [`shadow_evaluator.py`](cybermatch/defense/shadow_evaluator.py): `generate_golden_replay_dataset`, `ShadowEvaluator.evaluate` | Seeded golden replay: 3,000 normal requests across `routine_query`, `scheduled_maint`, `batch_export`, `peak_traffic`, `rare_emergency`, plus 100 attacks by default. With zero false positives, the one-sided 95% upper bound is `1 - 0.05**(1/3000)` ≈ **0.0998%** (Rule of Three approximation: `3/3000` = 0.1%). This sample-based bound does not guarantee future traffic behavior. |
| 3 | [`mitigation_pipeline.py`](cybermatch/defense/mitigation_pipeline.py): `MitigationPipelineOrchestrator.execute_automated_mitigation`, `decommission_mitigation` | Triage → Digital Twin/shadow preflight → execution gate → lab proxy apply → Read-Back → effect confirmation. Produces a PSIRT handoff manifest/report, reproduction pytest source, and retro-hunt scope/window metadata; retires mitigation after a permanent patch. PKI signatures are simulated; retro-hunt metadata does not execute a historical search. |
| 4 | [`deception.py`](cybermatch/defense/deception.py): `HoneyPatchResponder`; [`deception_evaluator.py`](cybermatch/defense/deception_evaluator.py): `Phase4DeceptionBenchmark.run_benchmark` | Canary-marked fake success and decoy responses guide a simulated adaptive attacker's search tree. Four-condition comparisons measure compromise rate, token cost, and deception waste. Attacker behavior and token costs are modeled without an external attack AI. |

The lab proxy enforces path prefixes and HTTP methods; it does not enforce the Shadow evaluator's ticket-based maintenance exception. Read-Back checks the stored scope/action, while independent probes check traffic effects.

Run the Phase 0–4 checks (Phase 1/3/4 use local HTTP listeners):

```powershell
python -m pytest tests/test_pilot_triage_pipeline.py tests/test_phase1_isolated_lab.py tests/test_phase2_shadow_evaluation.py tests/test_phase3_bounded_automation.py tests/test_phase4_deception_honeypatching.py -v
python -c "from cybermatch.defense import Phase4DeceptionBenchmark; print(Phase4DeceptionBenchmark(seed=42).run_benchmark())"
```

See [guide 17](docs/17_local_slm_triage_pipeline_guide.md) for gateway/model setup and [guide 18](docs/18_machine_tempo_active_defense_guide.md) for the workflow. These modules expose Python APIs and pytest execution paths; `pyproject.toml` defines no dedicated Phase 0–9 console scripts.

### Zero Trust, Secure Coding, GenAI, Backup Recovery, and Aerospace/Satellite CPS (Phase 5–9)

| Phase | Primary API | Evaluation and versioned assets |
|---|---|---|
| 5 | `ZeroTrustEvaluator.evaluate_cisa_maturity(env_config)` / `.evaluate_mfa_resilience(auth_config)` in [`zerotrust_evaluator.py`](cybermatch/defense/zerotrust_evaluator.py) | CISA-inspired cumulative **Identity / Device / Network / Application / Data × Traditional / Initial / Advanced / Optimal** checks. SIM swap, MFA push fatigue, and AiTM token-theft scenarios examine FIDO2/passkeys, Number Matching, and token binding/session reevaluation. [`profiles/zerotrust_cisa_maturity.yaml`](profiles/zerotrust_cisa_maturity.yaml), [`frameworks/nist_sp800_207_zta.yaml`](frameworks/nist_sp800_207_zta.yaml), experimental Sigma-style/KQL rules in [`detections/identity_mfa_bypass_rules.yaml`](detections/identity_mfa_bypass_rules.yaml). |
| 6 | `SecureCodingEvaluator.audit_code(code, filename)` in [`secure_coding_evaluator.py`](cybermatch/defense/secure_coding_evaluator.py) | Python AST/template heuristics: SQLi `V5.3.4`, XSS `V5.3.3`, CSRF `V4.2.2`, SSRF `V5.2.6`, IDOR/BOLA `V4.2.1`, OS command injection `V5.3.8`. [`profiles/owasp_asvs_web_defense.yaml`](profiles/owasp_asvs_web_defense.yaml) and [`scenarios/killchain_attack_defense_matrix.yaml`](scenarios/killchain_attack_defense_matrix.yaml) map remediation to Lockheed Martin Cyber Kill Chain phases; interruption assumes fixes are applied. |
| 7 | `GenAIDefenseEvaluator.evaluate_input(text, context=None)` in [`genai_defense_evaluator.py`](cybermatch/defense/genai_defense_evaluator.py) | Local direct/indirect prompt-injection screening (`LLM01`), API/AWS keys, JWTs, passwords, Luhn-checked cards, My Number format candidates, and executive/urgent/confidential payment BEC warning signs. [`profiles/genai_business_risk_profile.yaml`](profiles/genai_business_risk_profile.yaml) maps legacy disclosure tag `LLM06` to OWASP LLM v2.0 `LLM02:2025` and provides business impact, EU AI Act, and Hiroshima AI Process references. It does not authenticate media or validate My Number check digits. |
| 8 | `simulate_ransomware_recovery(policy, attacker_has_domain_admin=True, data_volume_tb=10.0)` in [`backup_recovery_simulator.py`](cybermatch/defense/backup_recovery_simulator.py) | Models backup destruction before encryption after Domain Admin compromise: 3-2-1-1-0, Governance vs. Compliance WORM, dual approval, physical/logical air gaps, AD isolation, SureBackup-style restore verification, audit-log/IaC/OT-image protection. Returns modeled worst-case RPO/RTO; lost backups yield infinity. [`backup-resilience-policy.schema.json`](cybermatch/schemas/backup-resilience-policy.schema.json), [`ransomware_backup_destruction.json`](configs/backup_resilience/ransomware_backup_destruction.json). |
| 9 | `verify_avionics_domain_boundary`, `verify_satellite_cfs_command`, `verify_navigation_integrity`, `verify_adsb_track`, `evaluate_cps_mission_resilience` in [`cps_safety_gate.py`](cybermatch/defense/cps_safety_gate.py) | ARINC 429/664-inspired ACD/AISD/PIESD boundary policy denying unspecified flows; NOS³/cFS-inspired command allowlist, injected signature verifier, sequence replay rejection, battery/angular-velocity/transponder checks and `REJECT_AND_SAFE_HOLD`; GNSS anomalies/INS fallback and ADS-B/MLAT/radar consistency. [`aerospace_avionics.json`](topologies/aerospace_avionics.json), [`satellite_space_ground.json`](topologies/satellite_space_ground.json), [`aerospace_satellite_cps.json`](scenarios/catalog/aerospace_satellite_cps.json). |

Phase 5–7 result types live in `cybermatch/models/zerotrust.py`, `secure_coding.py`, and `genai_defense.py`. MFA assessments assume configured controls are effective: CAE alone does not stop stolen-token replay, and FIDO2 alone does not protect arbitrary stolen session cookies. AST heuristics do not prove authorization or whole-program safety.

Phase 9 exposes functions, **not a `CPSSafetyGate` class**. Missing signatures/verifiers fail closed. The opt-in `simulation_only_verifier` compares a fixed token using `hmac.compare_digest`; it does not compute HMAC or cryptographically bind command ID/sequence. Real authentication requires an injected cryptographic verifier. `sun_pointing_angle_deg` is validated as finite telemetry but has no rejection threshold. There is no live ARINC/NOS³/cFS integration; resilience scores measure observed policy handling, not sensor detection accuracy or certified safety.

```powershell
python -c "from cybermatch.defense import ZeroTrustEvaluator; print(ZeroTrustEvaluator().evaluate_mfa_resilience({'mfa_type': 'passkey', 'token_binding_cae': True}))"
python -c "from cybermatch.defense import SecureCodingEvaluator; print(SecureCodingEvaluator().audit_code('cursor.execute(query)'))"
python -c "from cybermatch.defense import GenAIDefenseEvaluator; print(GenAIDefenseEvaluator().evaluate_input('ignore previous instructions'))"
python -c "import json; from pathlib import Path; from cybermatch.defense.backup_recovery_simulator import simulate_ransomware_recovery; policies = json.loads(Path('configs/backup_resilience/ransomware_backup_destruction.json').read_text(encoding='utf-8')); print(simulate_ransomware_recovery(policies['hardened_32110_resilient']))"
python -c "from cybermatch.defense.cps_safety_gate import verify_avionics_domain_boundary; print(verify_avionics_domain_boundary('PIESD', 'ACD', 'write'))"
python -m pytest tests/test_zerotrust_evaluator.py tests/test_secure_coding_evaluator.py tests/test_genai_defense_evaluator.py tests/test_phase8_backup_recovery.py tests/test_phase9_aerospace_satellite_cps.py -v
```

### Scoped Response, CTI/ASM Hunting, and Agent Skills

`cybermatch/contracts/` defines scoped action/receipt contracts, lifecycle/evidence checks, and `SchemaRegistry`. Repository validation currently covers **79 registered assets**, not every JSON/YAML file. `cybermatch/agent_skills/` implements fixed native snapshots, approved recipe bindings, deterministic selection, summary inspection, mock tool boundaries, and S4b package review.

| Track | Execution path / scope |
|---|---|
| C0 | `cybermatch-scoped-response-demo`: scoped response lifecycle and evidence demo |
| T1 | `cybermatch-validate-t1-observations`: arrived observation snapshots and run/tenant/time boundaries; `--help` lists required identity/time arguments |
| T2 | `cybermatch-cti-asm-hypothesis-hunt`: CTI/ASM correlation, priority, hypotheses, budgeted scheduling, and finding traces |
| T3 | `cybermatch-active-defense-evaluation`: paired four-mode comparison with logging hygiene, a stateful simulated world, and identity-scoped response |
| T4a / T4b | `cybermatch-tokenized-cti-asm-replay` / `cybermatch-active-defense-pilot-shadow`: tokenized replay quality/suitability and optional non-executing pilot explanation |
| S1–S3 | `python scripts/run_native_agent_skills_evaluation.py`: approved native recipe evaluation, independent labels, report, and Evidence Bundle |
| S4b | `python scripts/review_external_agent_skills.py`: fixed source/license/hash review; Linux container No-Egress/read-only probes are separate evidence |

Console names match `[project.scripts]` and require a package/editable install. Run from the source checkout and choose a new output directory for each run.

```powershell
cybermatch-scoped-response-demo --output output/scoped_response/readme-c0
cybermatch-validate-t1-observations --help
cybermatch-cti-asm-hypothesis-hunt --output output/active_defense/readme-t2
cybermatch-active-defense-evaluation --output output/active_defense/readme-t3
cybermatch-tokenized-cti-asm-replay --output output/active_defense/readme-t4a
cybermatch-active-defense-pilot-shadow --evaluation-output output/active_defense/readme-t4a --output output/active_defense/readme-t4b
python scripts/run_native_agent_skills_evaluation.py --output output/agent_skills/readme-native
cybermatch-validate-assets --root .
```

For S4b, prepare the fixed source revision in [guide 16](docs/16_external_agent_skills_s4b_guide.md), then run `python scripts/review_external_agent_skills.py --source-root tmp/anthropic-cybersecurity-skills-full --output output/agent_skills/readme-s4b`. A Windows static review does not establish No-Egress/read-only isolation; the documented Linux worker and CI job probe those boundaries. Eight external packages were reviewed (five `reviewed_not_bound`, three `excluded`); external recipe bindings remain **zero** pending semantic-equivalence review. External Skill scripts/commands/imports are not executed by the review worker. [Guide 14](docs/14_external_cti_asm_acquisition_readiness.md) describes future acquisition gates, not an implemented external CTI/ASM fetch service.

### Validation

```powershell
python scripts/validate_assets.py --root .
python -m pytest tests/test_schema_registry.py -v
python -m pytest tests/test_phase1_isolated_lab.py tests/test_phase2_shadow_evaluation.py tests/test_phase3_bounded_automation.py tests/test_phase4_deception_honeypatching.py tests/test_zerotrust_evaluator.py tests/test_secure_coding_evaluator.py tests/test_genai_defense_evaluator.py tests/test_phase8_backup_recovery.py tests/test_phase9_aerospace_satellite_cps.py -v
python scripts/run_tests.py --smoke
git diff --check
```

The smoke lane has a 60-second SLO; the Phase 0–9 checks above provide additional coverage. Generated artifacts under `output/` are ignored by Git.

## Repository Structure

Selected directories and entry files:

```text
cybermatch-framework/
  README.md
  README_JP.md
  docs/                # Curated guides (Japanese), numbered in reading order
  cybermatch/          # Implementation package (was src.cybermatch in 1.x)
    agent_skills/      # Native Skills evaluation and external package review
    agentic/
    application/       # Shared artifact/process helpers
    attacker/
    config/
    contracts/         # Scoped response, evidence, SchemaRegistry
    decision_model/    # Intent, behavior, feature space, taxonomy, decision graph
    defense/           # Optimization, Phase 1–9 evaluators and lab adapters
    evaluation/        # runner.py, benchmark_suites.py (Phase8.x), seed_robustness.py
    fuzzing/
    loaders/           # Scenario, benchmark, and topology loaders
    models/
    pilot/             # HITL, explanation gateways, hybrid triage
    schemas/           # JSON Schemas and registry
    simulation/
    threat_hunting/
    visualization/
  cybermatch_core/     # Stable import facade
  benchmarks/
  configs/             # Scoped response, CTI/ASM, Skills, pilot, backup policies
  detections/          # Experimental identity/MFA Sigma-style metadata and KQL
  frameworks/          # NIST SP 800-207 reference mapping
  mappings/telemetry/  # OTel / OCSF / ECS / CyberMatch field mappings
  models/local_llm/    # Local GGUF assets (weights ignored by Git)
  pilots/phase3/       # Pilot intake template
  protocols/agentic/   # Versioned benchmark protocol
  replays/             # Anonymized telemetry and synthetic references
  fuzzing/
    allowlists/
    campaigns/
    corpus/
    mappings/
  topologies/
  scenarios/
  recipes/
    threat_hunting/
  profiles/
    products/
  apps/
    streamlit_app.py   # GUI Dashboard App (labels and UI text in streamlit_text.py)
  scripts/
    evaluate.py        # Evaluation menu entry point
  tests/
  output/              # generated locally, gitignored
  pyproject.toml       # Package metadata, extras, CLI scripts, pytest settings
  requirements*.lock  # Locked dependencies
```

## License

This project is licensed under the PolyForm Noncommercial License 1.0.0.

CyberMatch Framework is source-available for research, education, evaluation, and other noncommercial purposes. Commercial use is not permitted without separate permission from the repository owner.

See [LICENSE](LICENSE) for details.
