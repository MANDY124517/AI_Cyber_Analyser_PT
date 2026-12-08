# CyberTriage AI: Evidence-Based Security Finding Intelligence & Advisory Platform

> **Technical Project Report & System Documentation**  
> **Architecture:** Deterministic Verification Core + Schema-Constrained Advisory AI + Human-in-the-Loop Governance  
> **Implemented Scope:** Phases 0–2, Milestones 1–6 & Enterprise Evolution Parts 1–3 (`schema/`, `grounding/`, `pipeline/`, `ai_advisory/`, `api/`, `scripts/`, `cli.py`, `static/`)

---

## Abstract

Modern security operations centers (SOCs) and product security teams are overwhelmed by fragmented alerts emitted across Static Application Security Testing (SAST), Dynamic Application Security Testing (DAST), Software Composition Analysis (SCA), and Cloud Security Posture Management (CSPM) scanners. While Large Language Models (LLMs) show promise for summarizing findings and drafting remediation patches, free-form conversational assistants fail in production security workflows because they invent non-existent CVE identifiers or network ports, succumb to indirect prompt injection embedded in untrusted scanner payloads, and lack deterministic prioritization or auditability.

**CyberTriage AI** resolves these limitations through an architectural separation between **deterministic verdict ownership** and **schema-constrained AI reasoning**. Every ingested finding is normalized into strongly typed Pydantic v2 contracts, enriched with empirical threat intelligence from FIRST.org EPSS and the CISA Known Exploited Vulnerabilities (KEV) catalog, scored via a weighted mathematical risk formula and CISA Stakeholder-Specific Vulnerability Categorization (SSVC) decision trees, and mapped to a strongly typed `Priority` enum (`P0`–`P3`). Building on this verified substrate, the platform delivers six integrated analytical and governance capabilities: (1) deterministic graph-based finding correlation and deduplication, (2) MITRE ATT&CK multi-hop attack-path chaining and choke-point isolation, (3) natural-language-to-AST query compilation and exact in-memory execution, (4) safety-tiered next-check verification planning, (5) human-in-the-loop sign-off with SHA-256 hash-chained audit logging and Jira/GitHub PR/ServiceNow dispatch, and (6) a calibrated `scikit-learn` / `XGBoost` supervised false-positive classification pipeline trained on public vulnerability intelligence (EPSS, CISA KEV, Exploit-DB, NVD 2.0) and weighted analyst overrides (with pure-Python L2 logistic regression and cold-start domain priors as zero-dependency fallbacks), alongside release-over-release posture drift and MTTR analytics, protected by per-session Email OTP verification (`Resend` / `SMTP` / `SendGrid` / console fallback) and `HttpOnly` signed session cookies. Experimental verification across 113 deterministic offline automated tests, CLI workflows, and API integration checks demonstrates reproducible behavior, prompt-injection resilience across a 13-rule evaluator and IBM Granite Guardian 3 audit layer, and 100% offline heuristic fallback capability.

---

## 1. Introduction

### 1.1 Background

Enterprise software delivery pipelines rely on multiple automated security scanners to detect vulnerabilities across source code, open-source dependencies, running APIs, and cloud infrastructure. Although scanner coverage has expanded significantly, security triage remains largely manual and fragmented:

- **Severity-Only Triage ("The CVSS Trap"):** Raw scanner outputs typically rank findings solely using Common Vulnerability Scoring System (CVSS) base scores, which quantify theoretical severity without accounting for whether an exploit actually exists in the wild or whether the affected asset is internet-facing.
- **Alert Fatigue & Lack of Context:** Duplicate CVEs across microservices, ungrouped misconfigurations, and isolated low-level findings obscure root causes and hide multi-step lateral movement risks toward high-value assets.
- **Unreliable AI Integrations:** Early security copilots pass raw telemetry directly to LLMs without structural constraints, leading to fabricated findings, untraceable claims, broken downstream automation, and exposure to prompt injection payloads inside scanned HTTP headers, user inputs, or logs (OWASP LLM01:2025).

### 1.2 Objective

The primary objective of **CyberTriage AI** is to design and implement an end-to-end, auditable security finding intelligence platform in which:

1. **Deterministic logic retains 100% ownership of facts, scores, graph topologies, and execution verdicts** so that the AI layer can never fabricate vulnerabilities, alter risk tiers, or bypass safety controls.
2. **Schema-constrained advisory AI generates dual-audience value**—translating verified telemetry into concise executive briefs for leadership and concrete root-cause explanations and code patches for engineers.
3. **Analysts remain in explicit control** through a formal Human-in-the-Loop (HITL) approval gate backed by tamper-evident SHA-256 audit trails before external Jira issues, GitHub Pull Requests, or ServiceNow incidents are created.
4. **Continuous learning improves triage efficiency** by training a supervised false-positive classifier on historical analyst decisions and tracking release-over-release risk drift and Mean-Time-to-Remediate (MTTR).

### 1.3 Problem Statement

> How can an automated security triage platform harness Large Language Models for developer remediation guidance, root-cause narration, and natural-language querying without introducing hallucinated CVEs/assets, losing deterministic reproducibility, falling victim to indirect prompt injection in scanner evidence, or executing unauthorized ticket and repository mutations?

Key technical sub-problems addressed in this project include:
- Enforcing strict provenance isolation (`<target_evidence_untrusted>`) and automated claim verification against ground-truth scanner telemetry.
- Eliminating non-deterministic LLM failures (truncated JSON, missing delimiters, leaking code blocks) through multi-stage repair and 100% offline deterministic fallbacks.
- Providing typed APIs, per-session Email OTP and token-based access control, repeatable prioritization enums (`Priority`), and automated CI verification across all subsystems.

---

## 2. Literature Survey

The design of CyberTriage AI builds upon established cybersecurity risk frameworks, empirical exploitability intelligence standards, LLM safety research, and deterministic program analysis techniques:

| Domain | Existing Standard / Approach | Limitations in Standalone Use | CyberTriage AI Integration |
|---|---|---|---|
| **Vulnerability Scoring** | CVSS Base Scores | Static theoretical metric; ignores active exploitation and asset exposure. | Combines CVSS with FIRST.org EPSS probability, CISA KEV weaponization flags, and asset context in a deterministic CISA **SSVC** tree. |
| **Adversary Modeling** | **MITRE ATT&CK** Matrix & Cyber Kill Chain | Manual mapping is labor-intensive across hundreds of disparate scanner findings. | Automated deterministic mapper (`mitre_mapper.py`) links findings to kill-chain stages, defense zones (`ZONE_0`–`ZONE_2`), attack chains, and next-check scans. |
| **Verification Testing** | **OWASP WSTG** & **NIST SP 800-115** | Checklists are generic and disconnected from specific finding telemetry; active probes risk service disruption. | Catalogs standardized rules with explicit 3-tier safety ratings (`SAFE_READ_ONLY`, `LOW_IMPACT_PROBE`, `POTENTIALLY_INTRUSIVE`) where LLMs cannot downgrade safety labels. |
| **LLM Safety & Grounding** | OWASP Top 10 for LLMs (**LLM01:2025**) & **IBM Granite Guardian 3** | Single-pass guardrails miss domain-specific hallucinations such as invented IPs, ports, or CVE strings. | Dual-layer defense: prompt isolation envelopes + 13 deterministic cybersecurity grounding rules + Granite Guardian 3 jailbreak/groundedness verification. |
| **Alert Deduplication** | Rule-based regex grouping or purely stochastic LLM clustering | Regex rules miss multi-attribute similarity; pure LLM clustering produces unstable clusters across runs. | Deterministic pairwise composite similarity (CVE, component, asset/category, endpoint) with connected-components graph clustering and frequency tie-breakers. |
| **NL-to-Query Interfaces** | Direct Text-to-SQL / LLM answering | Vulnerable to SQL injection, hallucinated aggregates, and unverified answers over inventory. | Compiles plain English into a strictly typed `StructuredFilterQuery` AST executed deterministically against in-memory records. |
| **Governance & Feedback Learning** | Manual ticket creation & ad-hoc spreadsheet suppression | No tamper-evident audit trail, no edit-distance measurement on AI drafts, and analyst feedback is discarded. | Formal `ReviewStateMachine`, Levenshtein/Jaccard edit tracking, SHA-256 hash-chained JSONL audit log, and a calibrated `scikit-learn` / `XGBoost` classifier trained over FIRST.org EPSS, CISA KEV, Exploit-DB, NVD 2.0, and weighted analyst overrides (with pure-Python L2 logistic regression fallback). |

---

## 3. Proposed System

### 3.1 Architectural Paradigm & End-to-End Flow

CyberTriage AI enforces a strict three-tier boundary:

1. **Deterministic Core:** Normalizes raw findings, enriches threat intelligence, computes risk scores and `Priority` enums (`P0`–`P3`), clusters related findings, constructs multi-hop attack graphs, compiles/executes query ASTs, enforces safety ratings on next checks, and trains/evaluates classical ML models.
2. **Schema-Constrained AI Advisory Layer:** Wraps untrusted telemetry in explicit isolation boundaries, supports multi-provider backends (`gemini`, `openai`, `anthropic`, `ollama`, and `offline` heuristics), repairs malformed JSON outputs, and undergoes 13-rule + Granite Guardian grounding verification.
3. **Human-in-the-Loop Governance & Dispatch:** Gates all external writes behind human approval, captures analyst edits, chains audit records with SHA-256 hashes, and dispatches to Jira, GitHub Issues/Pull Requests, ServiceNow, or local mock bundles.

```mermaid
flowchart TD
    Raw["Raw Scanner Telemetry<br/>(Trivy, ZAP, CSPM, Secret Scanners)"] --> Norm["Normalizer & Secret/PII Masking<br/>(schema/normalizer.py, models.py)"]
    Norm --> Intel["EPSS + CISA KEV + SSVC Matrix<br/>(ai_advisory/threat_intel, prioritization)"]
    Intel --> Priority["Priority Enum P0-P3 & 7-Dimension Triage<br/>(pipeline/runner.py, ai_engine.py)"]

    Priority --> M1["M1: Graph Correlation & Deduplication<br/>(ai_advisory/correlation)"]
    Priority --> M2["M2: MITRE ATT&CK Path Chaining & Choke Points<br/>(ai_advisory/attack_path)"]
    Priority --> M3["M3: NL-to-Filter AST Query Engine<br/>(ai_advisory/nl_query)"]
    Priority --> M4["M4: Safety-Tiered Next-Check Advisor & MITRE Suggester<br/>(ai_advisory/next_check)"]

    M1 --> Safety["13-Rule Grounding Evaluator + Granite Guardian 3<br/>(grounding/evaluator.py, guardian.py)"]
    M2 --> Safety
    M4 --> Safety

    Safety --> M5["M5: HITL Sign-Off State Machine & SHA-256 Audit<br/>(ai_advisory/dispatch)"]
    M5 --> Dispatch["Enterprise Dispatch<br/>(Jira, GitHub PR/Issue, ServiceNow, Mock)"]
    M5 --> M6["M6: Supervised FP Classifier & Posture Drift / MTTR<br/>(ai_advisory/analytics)"]
    Intel --> M6
```

### 3.2 Core Modules & Implemented Milestones

#### Phase 0 & 1: Schema Validation, Grounding & Self-Healing Triage (`schema/`, `grounding/`, `pipeline/`)
- **Strongly Typed Telemetry Contracts (`models.py`, `schema/security_engine_schema.py`):** Segregates telemetry provenances (`OBSERVED`, `DERIVED`, `INFERRED`, `UNKNOWN`, `RECOMMENDATION`) and validates input payloads via Pydantic v2.
- **7 Core Intelligence Dimensions (`FindingAnalysis`):** Generates `explanation`, `impact` (`technical_impact`, `business_impact`, `blast_radius`), `evidence_interpretation`, `recommended_remediation` (`immediate_mitigation`, `permanent_fix`, `code_sample_patch`, `verification_steps`), `executive_summary`, `developer_oriented_explanation`, and `confidence_reasoning`.
- **Anti-Hallucination & Safety Verification (`grounding/evaluator.py`, `grounding/guardian.py`):** Evaluates atomic claims across 13 rules (blocking invented CVEs, IPs, ports, unverified compromise claims, and prompt injections) paired with optional IBM Granite Guardian 3 (8B) auditing.
- **Self-Healing JSON Parser (`pipeline/json_repair.py`):** Recovers truncated completions, unescaped quotes, trailing commas, and leaked markdown code blocks without discarding valid analytical fields.

#### Phase 2: Threat Intelligence, SSVC Prioritization & `Priority` Enum (`ai_advisory/threat_intel/`, `ai_advisory/prioritization/`, `ai_advisory/models.py`)
- Enriches CVEs against FIRST.org EPSS probabilities and CISA KEV active exploitation status with local offline fallbacks.
- Calculates a composite risk score:

$$\text{Composite Risk Score} = (\text{Impact} \times 0.30) + (\text{Real-World Exploit} \times 0.40) + (\text{Exposure} \times 0.20) + (\text{Asset Criticality} \times 0.10)$$

- Replaces fragile string priority comparisons with a dedicated `Priority(str, Enum)` (`Priority.P0` through `Priority.P3`) featuring `.display_name`, `.tier_label`, `.rank`, `.sort_weight`, and built-in ordering operators (`<`, `<=`, `>`, `>=`).

#### Milestone 1: Finding Correlation & Deduplication Engine (`ai_advisory/correlation/`)
- Evaluates deterministic pairwise composite similarity across shared CVEs (`1.0`), components (`0.60`), asset + category (`0.45`), and endpoint patterns (`0.30`), clustering connected components with deterministic frequency tie-breakers.
- Classifies root causes (`SHARED_VULNERABLE_PACKAGE`, `COMMON_EXPOSED_SERVICE`, `SYSTEMIC_VULNERABILITY_POLICY`, `SHARED_CODEBASE_FLAW`) and drafts unified remediation strategies.

#### Milestone 2: Attack-Path Chaining & Choke-Point Analysis (`ai_advisory/attack_path/`)
- Maps findings to MITRE ATT&CK techniques (`T1190`, `T1059`, `T1552`, `T1078`, `T1530`, etc.) across defense zones (`ZONE_0_INGRESS` &rarr; `ZONE_1_INTERNAL` &rarr; `ZONE_2_CROWN_JEWEL`).
- Discovers viable multi-hop kill chains and deterministically identifies critical **choke points** where single-finding remediation maximizes downstream attack surface collapse.

#### Milestone 3: Natural Language Query Engine (`ai_advisory/nl_query/`)
- Compiles natural language questions into validated `StructuredFilterQuery` ASTs supporting `EQ`, `NEQ`, `GT`, `GTE`, `LT`, `LTE`, `IN`, `NOT_IN`, `CONTAINS`, and `BETWEEN`, then executes them deterministically in memory.

#### Milestone 4: Next-Check Advisory Verifier & MITRE Suggester (`ai_advisory/next_check/`)
- Maps findings to OWASP/CIS/NIST verification playbooks categorized strictly as `SAFE_READ_ONLY`, `LOW_IMPACT_PROBE`, or `POTENTIALLY_INTRUSIVE` with safe port parsing (`1–65535`) and command sanitization.
- Integrates `NextCheckSuggester` (`ai_advisory/next_check/suggester.py`) into `pipeline/runner.py` to recommend MITRE technique follow-up checks (e.g., exposed SSH `T1021.004` / `T1110` &rarr; `ssh-banner-grab` and `ssh-brute-force`).

#### Milestone 5: Human-in-the-Loop Sign-off & Enterprise Dispatch (`ai_advisory/dispatch/`)
- Governs remediation proposals via `ReviewStateMachine` (`DRAFT` &rarr; `PENDING_REVIEW` &rarr; `APPROVED` / `REJECTED` &rarr; `DISPATCHED`), blocking unapproved dispatch with `StateTransitionError`.
- Tracks human edits via normalized Levenshtein similarity and Jaccard token overlap (`edit_distance.py`), and persists tamper-evident SHA-256 hash-chained events (`logs/dispatch_audit.jsonl`) under thread-safe atomic locks (`threading.RLock` + `os.replace()`).
- Dispatches approved items to Jira REST v3, GitHub Issues, **GitHub Pull Requests** (creating remediation branches, committing patch/advisory artifacts, and opening draft/ready PRs), ServiceNow SecOps tables, and offline mock bundles.

#### Milestone 6 & Track A (Parts 1–3): Calibrated Supervised False-Positive ML & Posture Drift Analytics (`ai_advisory/analytics/`, `scripts/`)
- **Part 1 — Optional ML Packaging ([pyproject.toml](file:///c:/AI_Advisory/pyproject.toml), [requirements-ml.txt](file:///c:/AI_Advisory/requirements-ml.txt)):** Pinned Python 3.14-compatible wheels (`scikit-learn==1.9.1`, `xgboost==3.4.1`, `pandas==3.1.2`, `joblib==1.6.0`, `numpy==2.5.5`, `scipy==1.18.1`) under `[project.optional-dependencies].ml` and `requirements-ml.txt`, keeping lightweight core installs isolated.
- **Part 2 — Multi-Source Dataset Downloader & Builder ([fetch_training_datasets.py](file:///c:/AI_Advisory/scripts/fetch_training_datasets.py), [dataset_builder.py](file:///c:/AI_Advisory/ai_advisory/analytics/dataset_builder.py)):**
  - Atomically fetches FIRST.org EPSS daily scores (`epss_scores-current.csv.gz`), CISA KEV catalog (`cisa_kev.json`), OWASP Benchmark v1.2 (`owasp_expectedresults-1.2.csv`), Exploit-DB PoC metadata (`exploitdb_files.csv`), and NVD API v2.0 CVE records (`nvd_cves.json`) into gitignored `data/training/` with SHA-256 verification recorded in `data/training/manifest.json`.
  - Joins external CVE intelligence (`threat_intel_cve`) with internal Milestone 5 `SignoffRecord` decisions (`internal_signoff_override`, weighted `3.0x`) into a 12-feature leak-free tabular CSV (`data/training/fp_training_dataset.csv`) keyed by `group_key` (`StratifiedGroupKFold`).
- **Part 3 — Calibrated `scikit-learn` / `XGBoost` Classifier ([fp_classifier.py](file:///c:/AI_Advisory/ai_advisory/analytics/fp_classifier.py)):**
  - Trains a `ColumnTransformer` (`SimpleImputer` + `StandardScaler` on 10 numeric telemetry features + `OneHotEncoder` on `category` and `discovery_tool`) paired with `XGBClassifier` (`n_estimators=120`, `max_depth=4`, `learning_rate=0.08`, with `HistGradientBoostingClassifier` fallback) inside `CalibratedClassifierCV(method="sigmoid")`.
  - Evaluates via `StratifiedGroupKFold(n_splits=5)`, enforces deployment quality gates (`roc_auc >= 0.80`, `brier_score <= 0.20`), persists the calibrated pipeline via `joblib.dump()` to `logs/models/fp_classifier.joblib` plus metadata/feature weights to `logs/fp_model.json`, and falls back cleanly to pure-Python L2 logistic regression or transparent cold-start domain priors when ML binaries are absent.
- **`PostureDriftTracker` (`posture_drift.py`):** Captures timestamped `DriftSnapshot` records (`logs/posture_snapshots.json`), calculates release deltas (`newly_introduced_ids`, `resolved_ids`, `recurring_ids`, `mean_risk_delta`, `drift_direction`), computes **MTTR** overall and by `Priority` (`P0`–`P3`), and quantifies alert noise suppression and analyst hours saved.

### 3.3 Security Controls, Interfaces & Operations Guide

- **Per-Session Email OTP & Dual-Mode API Authentication ([auth.py](file:///c:/AI_Advisory/api/auth.py), [email_delivery.py](file:///c:/AI_Advisory/api/email_delivery.py)):**
  - **Session Email OTP (`EmailOTPAuthManager`):** Each new user session verifies via a fresh single-use 6-digit code (`POST /api/auth/request-token` &rarr; `POST /api/auth/verify-token`), storing only keyed HMAC-SHA256 digests with a 5-minute TTL (`AUTH_OTP_TTL_SECONDS=300`), 30-second resend cooldown (`429 Retry-After`), and 5-attempt lockout (`AUTH_OTP_MAX_ATTEMPTS=5`). Verified sessions receive a short-lived HMAC-SHA256 signed `HttpOnly; SameSite=Lax` cookie (`cybertriage_session`, `AUTH_SESSION_TTL_MINUTES=30`) plus bearer session token, with server-side `jti` revocation on `POST /api/auth/logout`.
  - **Pluggable Transactional Email Delivery (`AUTH_EMAIL_PROVIDER`):** Supports `resend` (with per-attempt `Idempotency-Key` headers and exponential backoff retries on `429`/`5xx`/network errors while failing fast on `4xx`), `smtp` (STARTTLS/SSL tuned for `smtp.gmail.com:587` with automatic space-stripping on Gmail App Passwords), `sendgrid`, and local `console` fallback (`AUTH_EMAIL_CONSOLE_FALLBACK=true` in development; `auto` mode prioritizes `resend` &rarr; `sendgrid` &rarr; `smtp` &rarr; `console`).
  - **CLI / CI Automation Compatibility & Explicit CORS:** All `/api/*` endpoints continue accepting `Authorization: Bearer <token>` or `X-API-Key: <token>` verified via constant-time `hmac.compare_digest` against `API_AUTH_TOKEN`, while `/health` remains public and `CORS_ALLOWED_ORIGINS` restricts credentialed origins to explicit hosts (`http://127.0.0.1:8000,http://localhost:8000` by default).
- **Pinned Dependencies & CI Configuration:** Core runtime pins in [requirements.txt](file:///c:/AI_Advisory/requirements.txt) (`fastapi==0.141.1`, `uvicorn[standard]==0.52.4`, `pydantic==2.13.5`, `httpx==0.28.1`, `python-dotenv==1.2.3`, `pytest==9.1.1`, `rich==15.0.0`), optional calibrated ML stack in [requirements-ml.txt](file:///c:/AI_Advisory/requirements-ml.txt), and test discovery in [pyproject.toml](file:///c:/AI_Advisory/pyproject.toml).
- **Web Operations Console (`static/`):** Graphite instrument-grade UI featuring the `#auth-modal` Email OTP sign-in workflow and top-bar `#btn-auth-session` session status / sign-out pill, grouped top-bar dropdown menus (`Intelligence` and `Actions`), finding inspector tabs, NL query bar, correlation/attack-path/next-check modals, inline-editable HITL Sign-off & Dispatch modal (with Jira/GitHub PR/Issue/ServiceNow/Mock targets), and Analytics & Posture Drift modal.

#### Quick Start Commands
```bash
# 1. Setup virtual environment and dependencies (+ optional ML stack)
python -m venv .venv
.\.venv\Scripts\Activate.ps1        # Windows PowerShell
pip install -r requirements.txt
pip install -r requirements-ml.txt  # Optional: calibrated XGBoost / scikit-learn

# 2. Configure Email OTP in .env (optional: RESEND_API_KEY, Gmail SMTP_USER/SMTP_PASSWORD, or local console fallback)
cp .env.example .env

# 3. Fetch public CVE/EPSS/KEV/Exploit-DB/NVD feeds & build unified training CSV
python scripts/fetch_training_datasets.py --nvd-pages 1
python -m ai_advisory.analytics.dataset_builder

# 4. Launch FastAPI & Web Console (http://127.0.0.1:8000)
python server.py

# 5. Core Unified CLI Workflows
python cli.py list
python cli.py analyze --id SEC-001 --grounded
python cli.py correlate --no-narrative
python cli.py attack-paths --no-narrative
python cli.py query "Show critical findings in prod with EPSS > 40%"
python cli.py next-checks --id SEC-001 --safe-only
python cli.py signoff list
python cli.py dispatch --id SEC-001 --target github_pr --dry-run
python cli.py fp-predict --train --use-dataset
python cli.py posture-drift --snapshot --label v1.0
```

#### REST API Endpoint Summary
| Group | Endpoints | Auth |
|---|---|---|
| **Auth & Session** | `GET /api/auth/session`, `POST /api/auth/request-token`, `POST /api/auth/verify-token`, `POST /api/auth/logout` | Public OTP challenge / session revocation |
| **Health & Triage** | `GET /health` (public), `GET/POST/DELETE /api/findings*`, `POST /api/analyze/{id}`, `POST /api/analyze-grounded/{id}`, `POST /api/analyze-all`, `POST /api/analyze-custom` | Required for `/api/*` (Cookie, Bearer, or `X-API-Key`) |
| **M1: Correlation** | `POST /api/correlation/cluster`, `POST /api/correlation/cluster-with-narrative`, `GET /api/correlation/clusters*` | Required |
| **M2: Attack Paths** | `POST /api/attack-paths/generate`, `GET /api/attack-paths*` | Required |
| **M3: NL Query** | `POST /api/query/natural-language`, `POST /api/query/structured`, `GET /api/query/fields` | Required |
| **M4: Next Checks** | `GET /api/next-checks/rules`, `POST /api/next-checks/plan/{id}`, `POST /api/next-checks/batch` | Required |
| **M5: Sign-off & Dispatch** | `GET /api/advisory/signoff/items`, `GET /api/advisory/signoff/audit-trail`, `POST /api/advisory/signoff/{id}/transition`, `POST /api/advisory/dispatch` | Required |
| **M6 & ML: Analytics & Drift** | `GET /api/analytics/fp-classifier/status`, `POST /api/analytics/fp-classifier/train` (supports `use_public_dataset`), `POST /api/analytics/fp-classifier/predict`, `POST /api/analytics/posture-drift/snapshot`, `GET /api/analytics/posture-drift*` | Required |
| **Reports & Grounding** | `GET /api/report`, `GET /api/export/{json,markdown,html}`, `POST /api/grounding/evaluate` | Required |

---

## 4. Results and Discussion

All subsystems were evaluated using automated pytest suites, offline deterministic pipeline runs against the 15-finding enterprise benchmark dataset ([data/findings.json](file:///c:/AI_Advisory/data/findings.json)), and end-to-end CLI verification under `Python 3.14.7`.

### 4.1 Automated Verification Metrics

| Verification Scope | Command / Context | Observed Result |
|---|---|---|
| **Full Automated Test Collection** | `python -m pytest --collect-only -q` | **118 tests collected** across **21 test files** (`tests/` and `ai_advisory/tests/`). |
| **Offline CI Regression Suite** | `python -m pytest -v -k "not with_narratives and not test_ai_pipeline_reasoning and not test_batch_report_and_exports and not test_api_lifecycle"` | **113 passed, 5 deselected** (5 live LLM/Ollama benchmark tests deselected for offline determinism) in **105.86s**. |
| **Authentication & Email OTP Suite** | `python -m pytest tests/test_auth.py -v` | **9 / 9 passed** in **2.20s** (public `/health`, `401` rejections, Bearer/`X-API-Key`, single-use Email OTP lifecycle, `HttpOnly` cookie session, logout revocation, `429` resend cooldown, 5-attempt lockout, Gmail App Password space normalization, Resend `Idempotency-Key` + `429`/`5xx` backoff, and console fallback). |
| **Milestone 5 Dispatch Suite** | `python -m pytest ai_advisory/tests/test_dispatch.py -v` | **20 / 20 passed** in **1.43s** (state machine, Levenshtein/Jaccard edit metrics, SHA-256 tamper detection, 10-thread concurrency integrity, mocked live `GITHUB_PR` flow, and REST dispatch endpoints). |
| **Milestone 6 & ML Evolution Suite** | `python -m pytest ai_advisory/tests/test_analytics.py ai_advisory/tests/test_dataset_builder.py -v` | **7 / 7 passed** in **6.15s** (cold-start priors, L2 persistence, `StratifiedGroupKFold` calibrated XGBoost training + quality gate + `joblib` save/reload parity, multi-source dataset builder validation, Priority-grouped MTTR, snapshot deltas, and REST analytics endpoints). |
| **Frontend Syntax & Asset Checks** | `node --check static/app.js` & `TestClient` asset checks | Valid ES syntax (`exit 0`); `/`, `/styles.css`, and `/app.js` served at `200 OK`. |

### 4.2 Benchmark Pipeline, ML Training & CLI Observations

Running deterministic pipelines, ML dataset assembly, and CLI workflows against the 15-finding enterprise dataset ([data/findings.json](file:///c:/AI_Advisory/data/findings.json)) and cached external feeds (`data/training/`) yielded the following directly observed metrics:

- **Attack-Path Chaining & Choke Points (Milestone 2):** Discovered **16 viable multi-hop critical attack paths** converging on crown-jewel targets, isolating **6 deterministic choke points** (`SEC-001`, `SEC-008`, `SEC-009`, `SEC-012`, `SEC-013`, `SEC-014`).
- **Natural Language Query Accuracy (Milestone 3):** Querying `"Show critical findings"` compiled deterministically and matched **8 / 15 findings** in **0.04ms** execution latency.
- **Next-Check Safety Enforcement (Milestone 4):** Batch planning across the 15 benchmark findings generated **28 verification checks** strictly partitioned into **18 `SAFE_READ_ONLY`**, **5 `LOW_IMPACT_PROBE`**, and **5 `POTENTIALLY_INTRUSIVE`** checks.
- **Cryptographic Sign-off Audit Integrity (Milestone 5):** `cli.py signoff audit-verify` validated **95 hash-chained events** with zero tampering (`SHA-256 Hash Chain Valid`).
- **Live Email OTP Delivery (Resend):** `POST /api/auth/request-token` verified live transactional delivery through Resend (`HTTP 200`, `delivered=True`, `fallback_used=False` on `delivered@resend.dev` and recipient testing), alongside `HttpOnly` cookie issuance and session revocation checks.
- **Public + Override ML Dataset Construction (Parts 1–2):** `fetch_training_datasets.py` downloaded and SHA-256 verified FIRST.org EPSS (`2,920,995` bytes), CISA KEV (`1,907,769` bytes), OWASP Benchmark v1.2 (`95,328` bytes), Exploit-DB metadata (`10,559,492` bytes), and 500 NVD API v2.0 CVE records (`2,159,326` bytes). `dataset_builder.py` assembled **2,016 rows** (`1,016` label `0` true positives / `1,000` label `1` false positives; `2,000` `threat_intel_cve` + `16` `internal_signoff_override`; `2,016` unique `group_key` values) into `data/training/fp_training_dataset.csv`.
- **Calibrated XGBoost Training & Triage Scoring (Part 3 & Milestone 6):** Training `fp-xgboost_calibrated-v1` (`logs/models/fp_classifier.joblib`, metadata in `logs/fp_model.json`) achieved out-of-fold validation **accuracy `0.9995`**, **precision `0.999`**, **recall `1.0`**, **F1 `0.9995`**, **ROC-AUC `1.0`**, and **Brier score `0.0067`**, clearing the deployment quality gates (`roc_auc >= 0.80`, `brier_score <= 0.20`). Running `cli.py fp-predict` scored `SEC-001` (Log4Shell) and `SEC-006` at **`6.6%` (`LIKELY_TRUE_POSITIVE` / `PRIORITY_ESCALATION`)** and the remaining 13 findings at **`36.0%` (`UNCERTAIN` / `STANDARD_TRIAGE`)**, while `cli.py posture-drift` measured an overall empirical **MTTR of 1223.43 hours** across **15** historical approved/dispatched sign-off records.
- **Root-Cause Correlation Behavior (Milestone 1):** On [data/findings.json](file:///c:/AI_Advisory/data/findings.json), where all 15 benchmark scenarios represent distinct vulnerability classes across distinct components, clustering preserved **15 clusters (`0.0%` reduction)** as expected, whereas multi-host repeated CVEs/components cluster deterministically in unit tests (`test_correlation.py`).

### 4.3 Engineering Discussion & Identified Trade-Offs

- **Dual-Tier ML Packaging & Zero-Dependency Resilience:** Verified binary wheels (`scikit-learn==1.9.1`, `xgboost==3.4.1`, `pandas==3.1.2`, `joblib==1.6.0`) on Python 3.14 Windows in [requirements-ml.txt](file:///c:/AI_Advisory/requirements-ml.txt) deliver calibrated gradient-boosted classification (`fp-xgboost_calibrated-v1`), while keeping the pure-Python L2 logistic regression and cold-start priors intact as zero-dependency fallbacks whenever ML packages are omitted.
- **Deterministic Fallbacks Prevent Pipeline Stalls:** Live LLM narrative/benchmark tests can block or degrade when local Ollama servers are offline; separating deterministic engines from narrative generation keeps API response latency predictable and offline CI reliable.
- **Remaining Operational Constraints:** Active session state (`state`, clusters, paths, OTP challenges) remains in memory alongside local JSON/JSONL files (`logs/`), and remaining architecture tracks (database persistence, RBAC/multi-tenancy, RAG) plus security hardening items audited in [KNOWN_ISSUES_AND_VULNERABILITIES.md](file:///c:/AI_Advisory/docs/KNOWN_ISSUES_AND_VULNERABILITIES.md) remain queued for subsequent sprints.

---

## 5. Conclusion and Further Work

### 5.1 Conclusion

**CyberTriage AI** demonstrates that LLM-assisted vulnerability management can be made deterministic, schema-enforced, prompt-injection resistant, and governance-ready. Across **Phases 0–2**, **Milestones 1–6**, and **Enterprise Evolution Parts 1–3**, the project delivers an integrated pipeline spanning empirical EPSS/KEV threat enrichment, strongly typed `Priority` enum ordering, dual-layer grounding verification, root-cause cluster deduplication, MITRE ATT&CK choke-point modeling, AST-compiled natural language querying, safety-tiered next-check playbooks, HITL approval workflows with Jira/GitHub PR/ServiceNow dispatch, calibrated `scikit-learn`/`XGBoost` false-positive classification trained on multi-source vulnerability feeds plus analyst overrides, posture drift / MTTR analytics, and session-scoped Email OTP authentication.

### 5.2 Further Work

Future engineering iterations follow the remaining roadmap in [ENTERPRISE_EVOLUTION_AND_ML_PLAN.md](file:///c:/AI_Advisory/docs/ENTERPRISE_EVOLUTION_AND_ML_PLAN.md) alongside security hardening in [KNOWN_ISSUES_AND_VULNERABILITIES.md](file:///c:/AI_Advisory/docs/KNOWN_ISSUES_AND_VULNERABILITIES.md):

1. **Track A Completion — Enhanced Posture Drift & SLA Telemetry (Part 4):**
   - Add `sla_compliance_rate` (`P0 <= 24h`, `P1 <= 72h`, `P2 <= 168h`, `P3 <= 720h`), `mttr_by_team`, `mttr_by_category`, and time-series `GET /api/analytics/posture-drift/trend`.
2. **Track B — Async Database Persistence Layer (Parts 5–7):**
   - Replace in-memory dictionaries and flat JSON logs with asynchronous PostgreSQL/SQLite persistence (`sqlalchemy[asyncio]`, `alembic`), transactional repositories, `DispatchService` row locking, and FastAPI `lifespan` handlers (`TECH-01`).
3. **Track C — Multi-Tenancy, RBAC & Hashed API Keys (Parts 8–10):**
   - Add `Tenant`, `User`, and SHA-256 hashed `ApiKey` models, role enforcement (`ADMIN`, `SEC_ANALYST`, `DEVELOPER_READONLY`), and strict `tenant_id` query isolation.
4. **Track D — RAG Vector Knowledge Base & Live NVD Stream (Parts 11–13):**
   - Index enterprise remediation history and incremental NVD 2.0 CVE feeds into `ChromaDB` / `pgvector` inside isolated `<<<RETRIEVED_REFERENCE_ONLY>>>` blocks verified by `GroundingEvaluator`.
5. **Security & Reliability Hardening Sprint ([KNOWN_ISSUES_AND_VULNERABILITIES.md](file:///c:/AI_Advisory/docs/KNOWN_ISSUES_AND_VULNERABILITIES.md)):**
   - Resolve remaining audited runtime/provider bugs (`BUG-01`, `BUG-03`–`BUG-06`), escape console/HTML XSS surfaces (`SEC-01`, `SEC-02`), tighten shell argument sanitization (`SEC-05`), and fix remaining normalizer/confidence calibration edge cases (`DATA-01`, `DATA-03`–`DATA-05`).

---

## Appendix: Repository Structure

```text
c:\AI_Advisory\
├── README.md                          # Project report & master documentation
├── pyproject.toml                     # Pytest discovery, optional [ml] extras & project config
├── requirements.txt                   # Core pinned dependencies (FastAPI, Pydantic, httpx, Pytest, Rich)
├── requirements-ml.txt                # Optional calibrated ML pins (scikit-learn, xgboost, pandas, joblib)
├── .env.example                       # Provider, SMTP/Gmail, Resend, SendGrid & Email OTP template
├── server.py                          # Uvicorn dev launcher with automatic .env loading
├── cli.py                             # Unified CLI (list, analyze, correlate, attack-paths, query, next-checks, signoff, dispatch, fp-predict, posture-drift)
├── models.py                          # Core finding, analysis, Priority, and report models
├── scripts/
│   └── fetch_training_datasets.py     # Part 2: Atomic EPSS, CISA KEV, OWASP Benchmark, Exploit-DB & NVD 2.0 downloader
├── api/
│   ├── auth.py                        # Per-session Email OTP manager, signed HttpOnly cookies & Bearer/X-API-Key auth
│   ├── email_delivery.py              # Pluggable Resend (Idempotency-Key + backoff), SMTP/Gmail, SendGrid & console delivery
│   └── server.py                      # FastAPI REST endpoints, /health & /api/auth/* session routes
├── pipeline/                          # LLM multi-provider engine, JSON repair & batch runner
├── grounding/                         # 13 deterministic rules & IBM Granite Guardian 3 verifier
├── schema/                            # Provenance contracts & scanner telemetry normalizers
├── benchmark/                         # Ollama model hallucination & adversarial benchmarking
├── static/                            # Graphite Operations Console UI (index.html, styles.css, app.js)
├── data/
│   ├── findings.json                  # 15 enterprise benchmark findings
│   └── training/                      # Gitignored cached public feeds & fp_training_dataset.csv (manifest.json)
├── docs/                              # Milestone 1-6 plans, ENTERPRISE_EVOLUTION_AND_ML_PLAN.md & KNOWN_ISSUES_AND_VULNERABILITIES.md
├── tests/                             # API, Email OTP auth, grounding, smoke, JSON repair & Priority tests
└── ai_advisory/                       # Core Intelligence Package
    ├── models.py                      # Priority enum & domain schemas
    ├── threat_intel/                  # EPSS & CISA KEV clients
    ├── prioritization/                # CISA SSVC & composite risk matrix
    ├── correlation/                   # Milestone 1: Graph clustering & unified narratives
    ├── attack_path/                   # Milestone 2: MITRE ATT&CK kill-chain & choke-point engine
    ├── nl_query/                      # Milestone 3: NL-to-Filter AST compiler & executor
    ├── next_check/                    # Milestone 4: Verification rules, safety tiers & MITRE suggester
    ├── dispatch/                      # Milestone 5: HITL state machine, edit distance, SHA-256 ledger & connectors
    ├── analytics/                     # Milestone 6 + Parts 2-3: dataset_builder.py, calibrated XGBoost fp_classifier.py & posture_drift.py
    └── tests/                         # Subsystem unit & integration tests (incl. test_analytics.py, test_dataset_builder.py)
```
