# 🗺️ Master Project Phase Plan: AI as an Advisory Layer
### Evidence-Based Cybersecurity Platform

> **Guiding Principle**:  
> *Deterministic exploit-verification and mathematical scoring remain the absolute source of truth. The AI layer sits strictly on top to explain, correlate, chain, and summarize — always traceable back to concrete evidence IDs.*

---

## 1. Project Overview & Architectural Boundaries

This platform separates **deterministic verification** from **AI reasoning** to eliminate the false positives and hallucinations prevalent in autonomous agents:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. DETERMINISTIC CORE (Execution & Verification Engine)                     │
│ • Scanners & telemetry ingestion (CVE, DAST, SAST, CSPM, Secrets)          │
│ • Reproducible exploit validation (proof-of-concept evidence artifacts)     │
│ • Deterministic scoring formulas (CVSS + EPSS + KEV + SSVC Decision Trees)  │
│ • 100% authoritative verdict on finding validity and exploitability         │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ (Strongly Typed Schema Contracts)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 2. RETRIEVAL & CLASSICAL ML LAYER (Deterministic Grounding)                 │
│ • Real-time Threat Intel APIs (FIRST.org EPSS, CISA KEV catalog)            │
│ • Classical ML: Hierarchical/Jaccard clustering for cross-asset dedup       │
│ • Supervised false-positive classifier trained on analyst feedback          │
│ • Vector index over historical remediation playbooks and audit reports      │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ (Evidence-Anchored Context Only)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 3. SCHEMA-CONSTRAINED AI ADVISORY LAYER (Reasoning & Generation)             │
│ • Dual-audience 7-dimension analysis (Executive CISO + Developer Patches)   │
│ • Root-cause cluster narratives & deduplicated blast-radius analysis         │
│ • MITRE ATT&CK attack-path kill chain narratives                            │
│ • Natural-language query compiler (NL → structured DB filter)               │
│ • Advisory next-check scan planner (suggestions require human sign-off)     │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ (Traceable Claims with Evidence Citations)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 4. HUMAN-IN-THE-LOOP & DOWNSTREAM DISPATCH                                  │
│ • Epistemic segregation (Facts vs Inferences vs Assumptions vs Unknowns)    │
│ • Real-time guardrail interceptors (Deterministic rules + Granite Guardian)  │
│ • Review state machine: DRAFT → UNDER_REVIEW → APPROVED                     │
│ • Enterprise dispatch: Jira, ServiceNow, and automated GitHub PR diffs      │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Master Roadmap & Phasing Overview

```
Phase 0: Architecture, Schema & Telemetry Isolation       [COMPLETED]
Phase 1: Single-Finding Advisory Intelligence & Guardrails [COMPLETED]
Phase 2: Live Threat Intel & Risk Prioritization          [COMPLETED]
Milestone 1: Finding Correlation & Deduplication Engine   [COMPLETED]
Milestone 2: Attack-Path Narrative & MITRE ATT&CK Chaining [COMPLETED]
Milestone 3: Natural Language Query Engine (NL-to-Filter)  [COMPLETED]
Milestone 4: "Next-Check" Advisory Scanner Suggester       [COMPLETED]
──────────────────────────────────────────────────────────────────────────
Milestone 5: Human-in-the-Loop Sign-off & Jira/PR Dispatch [CURRENT FOCUS]
Milestone 6: Supervised False-Positive Classifier & Trends [PLANNED]
```

---

## 3. Comprehensive Phase-by-Phase Roadmap

### Phase 0: Foundations, Data Contracts & Security Isolation
- **Status**: **Completed**
- **Objectives**: Establish strictly typed Pydantic v2 schemas for all security telemetry, formalize data provenances, and prevent prompt injection from scanned targets.
- **Key Deliverables**:
  - `Security/schema/security_engine_schema.py`: 5 provenances (`OBSERVED`, `DERIVED`, `INFERRED`, `UNKNOWN`, `RECOMMENDATION`).
  - `Security/models.py`: Unified `SecurityFinding` and `StructuredEvidence` models.
  - `Security/pipeline/prompts.py`: Prompt isolation envelope (`build_isolated_prompt_payload`) isolating scanner payloads in `<target_evidence_untrusted>` tags to mitigate OWASP LLM01.

---

### Phase 1: Single-Finding Advisory Intelligence & Anti-Hallucination Guardrails
- **Status**: **Completed**
- **Objectives**: Transform disparate scanner alerts into dual-audience structured intelligence without hallucinating facts.
- **Key Deliverables**:
  - `FindingAnalysis` with **7 Core Dimensions**: Technical Explanation, Impact Analysis, Evidence Interpretation, Recommended Remediation (with code diffs), Executive Summary, Developer Explanation, and Confidence Reasoning.
  - Multi-backend LLM adapter supporting Ollama, Gemini, OpenAI, Claude, and offline heuristics.
  - Deterministic 13-rule fact-checking engine (`Security/grounding/rules.py`) forbidding invented CVEs, IPs, ports, and unproven exploitation affirmations.
  - IBM Granite Guardian 3 (8B) dual-engine safety interceptor (`Security/grounding/guardian.py`).
  - Dark-theme Cyber SOC Console (`Security/static/`) and FastAPI REST service (`Security/api/server.py`).

---

### Phase 2: Live Threat Intel & Risk Prioritization (Busting the "CVSS Trap")
- **Status**: **Completed**
- **Objectives**: Replace theoretical CVSS guesswork with empirical threat intelligence and deterministic decision trees.
- **Key Deliverables**:
  - `ai_advisory/threat_intel/`: FIRST.org EPSS API client (30-day exploit probability) and CISA KEV catalog client (confirmed weaponization & ransomware use).
  - `ai_advisory/prioritization/matrix.py`: Deterministic SSVC matrix (`ACT`, `ATTEND`, `TRACK_STAR`, `TRACK`) and weighted composite risk scoring.
  - `ai_advisory/narrative/generator.py`: Grounded AI narrative justifying why findings rank where they do.
  - Dashboard integration with real-time EPSS/KEV badges and SSVC decision pills.

---

### Milestone 1 (Phase 3): Classical Finding Correlation & Deduplication Engine
- **Status**: **Completed**
- **Objectives**: Group findings sharing a common root cause across assets and services using classical ML similarity, paired with an AI narrative explaining the cluster.
- **Key Deliverables**:
  - Hybrid correlation: deterministic clustering (TF-IDF, component similarity, CVE/CWE matching, asset tags) + generative root-cause summary.
  - Deduplicated blast-radius quantification (e.g. 40 container alerts $\rightarrow$ 1 base image patch).
  - API endpoint: `POST /api/correlation/cluster`.
  - SOC Console "Root-Cause Cluster" view with alert noise reduction metrics.

---

### Milestone 2 (Phase 4): Attack-Path Narrative & MITRE ATT&CK Chaining
- **Status**: **Completed**
- **Objectives**: Connect correlated, confirmed findings into a coherent, multi-step kill chain narrative demonstrating how an adversary can pivot across vulnerabilities.
- **Key Deliverables**:
  - Directed graph builder linking findings by asset topology, shared credentials, and privilege boundaries.
  - Stage mapping across the Cyber Kill Chain (Initial Access $\rightarrow$ Execution $\rightarrow$ Privilege Escalation $\rightarrow$ Lateral Movement $\rightarrow$ Data Exfiltration).
  - Generative narrative engine explaining the breach scenario, citing specific `finding_id`s and evidence at each step.
  - Interactive attack-graph timeline visualization in the SOC dashboard.

---

### Milestone 3 (Phase 5): Natural Language Query Engine over Findings (NL-to-Filter)
- **Status**: **Completed**
- **Objectives**: Enable analysts and CISOs to query inventory using natural language without the risk of AI-fabricated findings.
- **Key Deliverables**:
  - Schema-constrained LLM query compiler translating natural language (e.g. *"Show all critical internet-facing unpatched findings in prod with EPSS > 40%"*) into a structured JSON filter AST.
  - Deterministic query execution engine running against in-memory state or database.
  - Conversational search UI with instant filter chips and query explanation.

---

### Milestone 4 (Phase 6): "Next-Check" Advisory Scanner Suggester
- **Status**: **Completed**
- **Objectives**: Advise the deterministic scan scheduler or human pentester on deeper verification checks based on current findings.
- **Key Deliverables**:
  - Advisory planner mapping discovered services and vulnerabilities to recommended next-stage tests (e.g. exposed Redis $\rightarrow$ check unauthorized memory dump).
  - Safety boundary: suggestions require human analyst or deterministic scan scheduler approval before triggering tests.

---

### Milestone 5 (Phase 7): Human-in-the-Loop Sign-off & Enterprise Dispatch
- **Status**: **Current Focus**
- **Objectives**: Formalize analyst review governance and automate downstream ticketing.
- **Key Deliverables**:
  - Review state machine: `DRAFT` $\rightarrow$ `UNDER_REVIEW` $\rightarrow$ `APPROVED` / `REJECTED`.
  - Analyst edit-distance tracking (measuring how much humans modify AI drafts).
  - Export dispatchers: Jira ticket sync, ServiceNow incident generation, and automated GitHub PR patch branch creation.

---

### Milestone 6 (Phase 8): Supervised False-Positive Classifier & Posture Drift Analytics
- **Status**: **Planned**
- **Objectives**: Learn from analyst overrides and track vulnerability posture evolution over time.
- **Key Deliverables**:
  - Classical supervised classifier (scikit-learn / XGBoost) trained on analyst historical reject/accept feedback.
  - Posture drift tracker calculating delta risk score and MTTR trends release-over-release.

---

## 4. Verification and Governance Matrix

| Phase | Deterministic Engine Responsibility | AI Layer Responsibility | Human Responsibility |
|---|---|---|---|
| **Phase 0–2 (Done)** | Scans, verifies exploits, computes composite score & SSVC status | Explains finding, drafts patch, narrates prioritization | Reviews telemetry, verifies critical alerts |
| **Milestone 1** | Clusters findings via similarity threshold (100% reproducible) | Explains root-cause linkage & deduplicated impact | Validates cluster grouping |
| **Milestone 2** | Builds directed asset graph & validates pivot feasibility | Narrates end-to-end attacker kill chain | Approves pentest report narrative |
| **Milestone 3** | Executes structured filter over DB and returns real records | Translates plain English into structured JSON query | Inspects returned records |
| **Milestone 4** | Executes authorized scanner probes | Recommends next scans to run | Authorizes scanning offensive checks |
| **Milestone 5** | Enforces review state machine and API webhooks | Drafts ticket descriptions and Git diffs | Signs off before customer publish |
| **Milestone 6** | Computes trend deltas & trains supervised weights | Explains posture changes and drift drivers | Validates model training data |

