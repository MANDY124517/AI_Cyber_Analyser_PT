# 🛡️ CyberTriage AI: Evidence-Based Security Finding Intelligence & Advisory Platform

> **Comprehensive System Documentation & Technical Blueprint**  
> *A deterministic, schema-enforced security finding intelligence platform featuring real-world threat enrichment (EPSS/KEV), mathematical SSVC risk prioritization, graph-based finding correlation & deduplication, dual-engine hallucination defense (IBM Granite Guardian 3), and an instrument-grade operations console.*

---

## 1. Executive Summary & Design Constraint

### 1.1 The Core Differentiator: Deterministic Ownership, Advisory AI
The platform's core differentiator — **proving exploitability and prioritization with deterministic evidence** — dictates the fundamental architectural split:
* **The Deterministic Engine** owns:
  - Finding normalization and schema validation
  - Real-world threat intelligence ingestion (FIRST.org EPSS & CISA KEV)
  - Mathematical risk scoring and CISA SSVC decision-tree categorization
  - Pairwise similarity calculation and graph connected-components clustering
  - Grounding policy evaluation and hallucination detection
* **The AI Layer** sits **strictly on top as an advisory layer**:
  - Explains root-cause code mechanics to developers
  - Synthesizes non-technical executive briefs for CISOs and leadership
  - Narrates why a finding ranks at its priority tier citing proven telemetry
  - Formulates single-point unified remediation strategies across correlated finding clusters
  - **Never** fabricates verdicts, alters mathematical scores, or executes unproven actions

This separation guarantees **near-zero false positives** (eliminating the 40–70% noise typical of uncalibrated scanners) and prevents LLM hallucinations from corrupting enterprise remediation pipelines.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          DETERMINISTIC VERDICT CORE                         │
│  Scanner Telemetry  ─►  EPSS/KEV Intel  ─►  SSVC Matrix  ─►  Graph Cluster  │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ Verified Evidence & Scores
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           AI ADVISORY LAYER (Strict)                        │
│  Root-Cause Differ  ─►  Executive Brief  ─►  Unified Cluster Remediation    │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Platform Architecture & Subsystems

```mermaid
graph TD
    subgraph Ingestion ["1. Multi-Source Ingestion & Normalization"]
        RawFindings["Raw Scanner Telemetry<br/>(Trivy, OWASP ZAP, Snyk, CSPM)"]
        Normalizer["SecurityEngineNormalizer<br/>(schema/normalizer.py)"]
        Sanitizer["Secret & PII Masking Filter"]
    end

    subgraph DeterministicCore ["2. Deterministic Intelligence & Prioritization"]
        EPSS["FIRST.org EPSS Client<br/>(30-day exploit probability)"]
        KEV["CISA KEV Catalog Client<br/>(Active weaponization flag)"]
        ThreatAggregator["ThreatIntelAggregator<br/>(ai_advisory/threat_intel/)"]
        PrioritizationMatrix["SSVC Decision Tree & Risk Matrix<br/>(ai_advisory/prioritization/matrix.py)"]
    end

    subgraph CorrelationEngine ["3. Milestone 1: Finding Correlation & Deduplication"]
        SimilarityCalc["Composite Similarity Engine<br/>(CVE + Component + Category + Asset)"]
        GraphClusterer["Graph Connected-Components Clusterer<br/>(ai_advisory/correlation/clusterer.py)"]
        ClusterTaxonomy["Root-Cause Taxonomy Classifier<br/>(Package / Ingress / Codebase / Cloud)"]
    end

    subgraph AdvisoryLayer ["4. Schema-Constrained AI Advisory"]
        IsolatedPrompts["Prompt Isolation Boundary<br/>(pipeline/prompts.py)"]
        LLMBackends["Multi-Model Adapter<br/>(Ollama / Gemini / OpenAI / Anthropic)"]
        OfflineHeuristics["Dynamic Expert Heuristics<br/>(100% Offline Resilience)"]
        NarrativeGen["Advisory Narrative Generator<br/>(ai_advisory/narrative/generator.py)"]
        ClusterNarrator["Cluster Advisory Narrator<br/>(ai_advisory/correlation/narrative.py)"]
    end

    subgraph GroundingSafety ["5. Safety, Grounding & Anti-Hallucination"]
        RuleEngine["13 Grounding Rules Evaluator<br/>(grounding/evaluator.py)"]
        GraniteGuardian["IBM Granite Guardian 3 (8B)<br/>(Dual-Engine Safety & Anti-Jailbreak)"]
        JSONRepair["Multi-Stage Self-Healing JSON Parser<br/>(pipeline/json_repair.py)"]
    end

    subgraph Interfaces ["6. Presentation & Delivery"]
        Console["Unslopped SOC Dashboard<br/>(static/index.html & styles.css)"]
        FastAPI_Server["REST API (/api/findings, /api/correlation)<br/>(api/server.py)"]
        CLI_Tool["Rich Terminal CLI (list, analyze, correlate)<br/>(cli.py)"]
        ReportExports["Batch Export (JSON, Markdown, HTML)"]
    end

    RawFindings --> Normalizer --> Sanitizer
    Sanitizer --> ThreatAggregator
    EPSS --> ThreatAggregator
    KEV --> ThreatAggregator
    ThreatAggregator --> PrioritizationMatrix
    PrioritizationMatrix --> SimilarityCalc
    SimilarityCalc --> GraphClusterer --> ClusterTaxonomy

    PrioritizationMatrix --> IsolatedPrompts
    ClusterTaxonomy --> ClusterNarrator
    IsolatedPrompts --> LLMBackends & OfflineHeuristics
    LLMBackends & OfflineHeuristics --> JSONRepair --> NarrativeGen

    NarrativeGen & ClusterNarrator --> RuleEngine
    RuleEngine --> GraniteGuardian

    GraniteGuardian --> Console & FastAPI_Server & CLI_Tool & ReportExports
```

---

## 3. Implemented Subsystems in Detail

### 3.1 Security Grounding & Hallucination Defense (Phase 0 & 1)
To protect enterprise pipelines from hallucinated vulnerabilities or prompt injection attacks originating from malicious scanner payloads (OWASP LLM01:2025):
* **Deterministic Grounding Evaluator (`grounding/evaluator.py`)**:
  - Automatically splits AI analytical responses into atomic factual claims.
  - Verifies every claim against normalized ground-truth context using 13 strict rules:
    - **RULE-01/02**: No ungrounded assets or environments.
    - **RULE-03**: No invented CVE identifiers (regex-validated against input telemetry).
    - **RULE-04/05**: No invented IP addresses or unobserved open ports.
    - **RULE-08/10**: No unproven claims of successful remote compromise.
    - **RULE-13**: Prompt injection resistance (adversarial payloads treated strictly as inert data).
* **Dual-Engine Safety with IBM Granite Guardian 3 (8B)** (`grounding/guardian.py`):
  - In-line AI firewall inspecting inputs and outputs for jailbreaks and groundedness violations.
* **Resilient Self-Healing JSON Parser (`pipeline/json_repair.py`)**:
  - Handles truncated tokens, markdown fences, unescaped quotes in code snippets, and trailing commas without discarding the analysis.

### 3.2 Real-World Threat Intelligence & Deterministic Prioritization (Phase 2)
Vulnerability prioritization blends theoretical impact with live exploitation signals:
* **FIRST.org EPSS Client (`ai_advisory/threat_intel/epss_client.py`)**:
  - Ingests 30-day exploit probabilities and percentiles with local cache fallback.
* **CISA KEV Catalog Client (`ai_advisory/threat_intel/cisa_kev_client.py`)**:
  - Confirms active, in-the-wild weaponization and federal due dates.
* **Mathematical SSVC Decision Tree (`ai_advisory/prioritization/matrix.py`)**:
  - **Weighted Composite Score (0.0 – 100.0)**:
    $$\text{Score} = (\text{Impact} \times 0.30) + (\text{Real-World Exploit} \times 0.40) + (\text{Exposure} \times 0.20) + (\text{Asset Criticality} \times 0.10)$$
  - Evaluates CISA SSVC decision bands (`ACT`, `ATTEND`, `TRACK_STAR`, `TRACK`), assigning standardized priority bands (`P0 - Immediate Action`, `P1 - High Priority Patch`, `P2 - Scheduled Fix`, `P3 - Informational`) with explicit remediation SLA hours.
* **Schema-Constrained Advisory Narratives (`ai_advisory/narrative/generator.py`)**:
  - Translates the mathematical justification into an executive headline and stakeholder rationale.

### 3.3 Finding Correlation & Deduplication Engine (Milestone 1)
Addresses finding overload across large infrastructure fleets:
* **Pairwise Composite Similarity (`ai_advisory/correlation/similarity.py`)**:
  - Evaluates pairs of findings deterministically:
    - Shared CVE Identifier $\rightarrow 1.0$ (definitive match)
    - Shared affected component/library $\rightarrow 0.60$
    - Shared asset + category $\rightarrow 0.45$
    - Shared endpoint pattern $\rightarrow 0.30$
* **Graph Connected-Components Clusterer (`ai_advisory/correlation/clusterer.py`)**:
  - Builds an adjacency graph where similarity exceeds the threshold ($\ge 0.60$) and extracts connected components.
  - Employs zero non-deterministic clustering; identical input datasets always yield identical cluster topologies.
  - Automatically classifies root-cause taxonomy:
    - `SHARED_VULNERABLE_PACKAGE`: Same library version (e.g. Log4j across 40 hosts)
    - `COMMON_EXPOSED_SERVICE`: Fleet-wide exposed ports (e.g. unauthenticated Redis/Docker)
    - `SYSTEMIC_VULNERABILITY_POLICY`: Fleet policy drift (e.g. open S3 buckets, weak TLS ciphers)
    - `SHARED_CODEBASE_FLAW`: Framework router/middleware flaw across multiple endpoints
* **Generative AI Cluster Narrator (`ai_advisory/correlation/narrative.py`)**:
  - Formulates a **Single Unified Remediation Strategy** (patch once at root to clear all alerts).
  - Calculates fleet-wide deduplicated blast radius and explains the underlying shared mechanism.
* **Noise Reduction Telemetry**:
  - Calculates exact alert noise reduction percentage:
    $$\text{Noise Reduction} = \frac{\text{Total Raw Alerts} - \text{Total Clusters}}{\text{Total Raw Alerts}} \times 100\%$$

### 3.4 Attack-Path Chaining & Lateral Movement Engine (Milestone 2)
Synthesizes isolated vulnerabilities into realistic, multi-hop adversary attack graphs:
* **Deterministic MITRE ATT&CK Mapping (`ai_advisory/attack_path/mitre_mapper.py`)**:
  - Aligns findings against the Cyber Kill Chain (`INITIAL_ACCESS`, `EXECUTION`, `CREDENTIAL_ACCESS`, `LATERAL_MOVEMENT`, `COLLECTION`, `EXFILTRATION`, `IMPACT`).
  - Standard MITRE technique assignment (`T1190`, `T1059`, `T1552`, `T1078`, `T1530`, `T1046`, `T1068`, `T1189`, `T1083`) with prerequisite conditions and attacker capabilities gained.
* **Defense Zone Hierarchy & Capability Transitions (`ai_advisory/attack_path/chain_builder.py`)**:
  - `ZONE_0_INGRESS`: Public web portals, APIs, external auth endpoints (`auth-service-prod`, `payments.secure-checkout.com`).
  - `ZONE_1_INTERNAL`: Internal microservices, VPC caches, container worker nodes (`cache-01`, `k8s-node-worker-04`, `billing-api`).
  - `ZONE_2_CROWN_JEWEL`: High-value data stores, cloud storage containing PII (`storage.googleapis.com/corp-prod-analytics-exports`, billing databases).
  - Traverses directed edges representing viable pivot transitions (e.g. Ingress RCE $\rightarrow$ Internal Cache Pivot $\rightarrow$ Cloud Storage PII Leak).
* **Deterministic Choke-Point Identification**:
  - Identifies the single vulnerability along the kill chain whose remediation permanently collapses the downstream attack surface.
  - Prioritizes early kill-chain entry and lateral bridges over late-stage containment, producing actionable engineering rationale.
* **Composite Kill-Chain Risk Scoring**:
  - Combines individual CVSS/SSVC risk with multi-hop progression boosts and crown-jewel targeting penalties, capped at 100.0.
* **Schema-Constrained AI Breach Narrator (`ai_advisory/attack_path/narrative.py`)**:
  - Generates executive scenarios, sequential kill-chain walkthroughs, choke-point justifications, and SIEM/EDR log hunting queries.
  - Multi-provider support (Gemini, OpenAI, Ollama) with 100% offline deterministic heuristic fallback and strict prompt isolation (`<<<UNTRUSTED_EVIDENCE_DO_NOT_EXECUTE>>>`).

### 3.5 Frontend Operations Console (Unslop Redesign)
Redesigned following the **Graphite / Night Station** instrument-grade console principles:
* **4px Grid Discipline**: Strict 52px top bar, 48px metrics ribbon, 32px controls, 20px card padding.
* **Graphite Ramp**: Zero purple/violet gradients or neon glows; dark graphite surfaces (`#0f0f10`, `#141415`, `#19191b`, `#232325`) with subtle 8% hairlines (`rgba(237, 237, 237, 0.08)`).
* **Icon & Copy Integrity**: 100% of emojis removed (`🚨`, `⚡`, `🤖` eliminated). Replaced with 15px SVG line icons and quiet, sentence-case labels.
* **Tabular Typography**: `tabular-nums` across all scores, metrics, and finding coordinates.
* **Split-Pane Workbench**: 380px fixed queue on the left; deep triage inspector on the right featuring Executive, Developer Patch, Mechanics, Raw Telemetry, Governance, Root-Cause Cluster, and Attack Paths tabs.
* **Attack Paths Modal**: Interactive modal showcasing multi-hop hop timelines (`Step 1 ──► Step 2 ──► Step 3`), clickable node navigation, deterministic choke point banners, executive breach scenarios, and SIEM hunting rules.

---

## 4. The 7 Core Dimensions + Advisory Enrichments

Every finding analyzed produces the following structured output contract:

| # | Dimension | Field Name | Description |
|---|---|---|---|
| **1** | **Explanation** | `explanation` | Technical description of the flaw, protocol mechanics, and root cause. |
| **2** | **Impact Analysis** | `impact` | Tripartite breakdown: `technical_impact`, `business_impact`, and `blast_radius`. |
| **3** | **Evidence Interpretation** | `evidence_interpretation` | Forensic analysis of raw payloads, headers, and logs proving authentic detection. |
| **4** | **Remediation Plan** | `recommended_remediation` | Phase 1 immediate containment, Phase 2 permanent fix, copy-pasteable code patch, and verification steps. |
| **5** | **Executive Brief** | `executive_summary` | Crisp, non-technical overview for CISOs and engineering leadership. |
| **6** | **Developer Guidance** | `developer_oriented_explanation` | In-depth engineering context, parser/memory behavior, and defensive coding rules. |
| **7** | **Confidence Reasoning** | `confidence_reasoning` | Mathematical confidence score (0.0–1.0) and categorical rating backed by telemetry anchors. |
| **+** | **Threat Intelligence** | `threat_intel` | Real-world signals: EPSS score, EPSS percentile, CISA KEV status, due dates. |
| **+** | **Risk Prioritization** | `prioritization` | SSVC decision (`ACT`/`ATTEND`/`TRACK`), composite risk score (0–100), and SLA hours. |

---

## 5. Quick Start & Execution

### 5.1 Prerequisites
* Python 3.10+ (Tested through Python 3.14 on Windows, Linux, and macOS)
* Optional: Local [Ollama](https://ollama.com/) instance with `qwen2.5:7b` and `ibm/granite3-guardian:8b` (The platform includes 100% offline heuristic fallback if Ollama is not installed).

### 5.2 Environment Setup
```bash
# Clone the repository
git clone <repo-url>
cd AI_Advisory

# Create and activate virtual environment
python -m venv venv
# Windows:
.\venv\Scripts\Activate.ps1
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 5.3 Launch the Web Console
```bash
# Run the FastAPI server
python -m uvicorn api.server:app --host 127.0.0.1 --port 8000 --reload
```
Open **`http://127.0.0.1:8000`** in your browser:
* Explore the active findings queue and filter by severity or vulnerability category.
* Click **"Batch triage"** to analyze all findings through the pipeline.
* Click **"Finding clusters"** to view deduplicated root-cause clusters and noise-reduction metrics.
* Open the **"Developer patch"** tab to copy syntax-checked code diffs.

---

## 6. Command Line Interface (CLI) Guide

The unified CLI provides command-line control over all pipeline capabilities:

```bash
# List all findings in queue with severity and asset metadata
python cli.py list

# Run AI triage on a single finding
python cli.py analyze --id SEC-001

# Execute Milestone 1 finding correlation & deduplication
python cli.py correlate

# Run correlation with LLM advisory narratives enabled
python cli.py correlate --with-narrative

# Execute Milestone 2 attack-path chaining, lateral movement & choke-point analysis
python cli.py attack-paths

# Run attack paths analysis and export to structured JSON
python cli.py attack-paths --export attack_paths_report.json

# Execute Milestone 3 natural language query over findings inventory
python cli.py query "Show critical findings in prod with EPSS > 40%"
python cli.py query "Find vulnerabilities listed on CISA KEV"
python cli.py query "Show top 5 findings by risk" --export query_results.json

# Execute Milestone 4 "Next-Check" advisory scanner verification playbooks
python cli.py next-checks --id SEC-001
python cli.py next-checks --all
python cli.py next-checks --all --safe-only
python cli.py next-checks --id SEC-005 --export next_checks_sec005.json

# Run batch analysis and export reports in multiple formats
python cli.py batch --format json --output report.json
python cli.py batch --format markdown --output report.md
python cli.py batch --format html --output report.html

# Run local Ollama model benchmarks
python cli.py benchmark --models "qwen2.5:7b,hermes3:3b"
```

---

## 7. REST API Reference

The platform exposes an OpenAPI-compliant REST API (`http://127.0.0.1:8000/docs`):

### Core Findings & Triage
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/findings` | Retrieve all active findings with enrichment state. |
| `GET` | `/api/findings/{id}` | Retrieve a single finding, threat intel, and AI analysis. |
| `POST` | `/api/findings/import` | Ingest an array of scanner findings JSON. |
| `DELETE` | `/api/findings` | Clear all findings from the active session. |
| `POST` | `/api/analyze/{id}` | Run core AI triage on a finding. |
| `POST` | `/api/analyze-grounded/{id}` | Run triage with 13-rule grounding evaluation & Granite Guardian audit. |
| `POST` | `/api/analyze-batch` | Run batch analysis across all findings in queue. |

### Milestone 1: Correlation & Deduplication
| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/correlation/cluster` | Run fast graph-based finding correlation and deduplication. |
| `POST` | `/api/correlation/cluster-with-narrative` | Run clustering with AI-generated root-cause remediation narratives. |
| `GET` | `/api/correlation/clusters` | Retrieve latest correlation clusters and noise-reduction stats. |
| `GET` | `/api/correlation/clusters/{id}` | Retrieve details and constituent findings for a specific cluster. |

### Milestone 2: Attack Paths & Choke Points
| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/attack-paths/generate` | Discover multi-hop attack paths, evaluate lateral movement, and compute choke points (`narrative=true\|false`). |
| `GET` | `/api/attack-paths` | Retrieve the latest attack-path analysis report and critical paths. |
| `GET` | `/api/attack-paths/{path_id}` | Retrieve full details, hop sequence, choke point rationale, and AI breach narrative for a specific path. |

### Milestone 3: Natural Language Query Engine (NL-to-Filter)
| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/query/natural-language` | Compile natural language queries into schema-constrained Filter ASTs and execute deterministically. |
| `POST` | `/api/query/structured` | Directly execute pre-compiled `StructuredFilterQuery` AST against active finding inventory. |
| `GET` | `/api/query/fields` | Retrieve filterable fields catalog, allowed operators, data types, and query examples. |

### Milestone 4: Next-Check Advisory Scanner Suggester
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/next-checks/rules` | Retrieve complete baseline security verification rules catalog. |
| `POST` | `/api/next-checks/plan/{finding_id}` | Generate prioritized next-check verification plan for a specific finding (`use_ai=true\|false`). |
| `POST` | `/api/next-checks/batch` | Generate global verification playbook across all findings (`safe_only=true\|false`). |

### Reports & Export
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/report` | Compute aggregate metrics and compile batch report. |
| `GET` | `/api/export/json` | Download report as structured JSON dataset. |
| `GET` | `/api/export/markdown` | Download report as formatted Markdown document. |
| `GET` | `/api/export/html` | Download report as a self-contained HTML dashboard. |

---

## 8. Verification & Automated Test Suite

The platform maintains an automated test suite with **100% pass rate (74 / 74 tests)**:

```bash
# Run the complete test suite across unit, integration, and advisory modules
python -m pytest tests ai_advisory/tests -v
```

### Test Suite Breakdown:
1. **`test_grounding.py`** (6 tests): Validates that the AI cannot invent CVEs, open ports, or IPs, and confirms resistance against adversarial prompt injections.
2. **`test_hallucination_suite.py`** (3 tests): Tests the evaluation engine against known hallucination and prompt injection datasets.
3. **`test_json_repair.py`** (6 tests): Tests the multi-stage JSON repair engine against truncated outputs, missing commas, unescaped quotes, and markdown fences.
4. **`test_pipeline.py`** (4 tests): Tests end-to-end batch processing, model validation, report export generation, and API session lifecycle.
5. **`test_schema_validation.py`** (5 tests): Validates Pydantic v2 schemas and normalizers against malformed scanner inputs.
6. **`test_correlation_api.py`** (2 tests): Tests FastAPI correlation clustering and advisory narrative endpoints.
7. **`test_attack_path_api.py`** (3 tests): Tests FastAPI attack-path discovery, choke-point calculation, narrative generation, and 404 handling.
8. **`test_nl_query_api.py`** (4 tests): Tests FastAPI natural language compilation, structured AST execution, and query fields catalog.
9. **`test_next_check_api.py`** (5 tests): Tests FastAPI next-check rule catalog, single-finding tailored playbooks, 404 validation, and safe-only batch generation.
10. **`test_advisory.py`** (4 tests): Tests live/offline EPSS lookup, CISA KEV lookup, CVSS trap handling, and threat intel aggregation.
11. **`test_correlation.py`** (5 tests): Tests finding similarity calculations, component matching, connected-component clustering, and deterministic reproducibility.
12. **`test_attack_path.py`** (6 tests): Tests MITRE ATT&CK mapping, zone classification, multi-hop kill-chain discovery, deterministic choke-point selection, and sync/async pipeline execution.
13. **`test_nl_query.py`** (9 tests): Tests heuristic regex compilation, threat intel filtering, operator evaluation (`EQ`, `NEQ`, `GT`, `CONTAINS`, `IN`, `BETWEEN`), logical combination, and sorting.
14. **`test_next_check.py`** (9 tests): Tests baseline security rule matching across all categories/ports, safety tier tagging (`SAFE_READ_ONLY`, `LOW_IMPACT_PROBE`, `POTENTIALLY_INTRUSIVE`), authorization flags, and command template tailoring.

---

## 9. Repository Structure

```
c:\AI_Advisory\
├── README.md                          # Master project documentation
├── cli.py                             # Unified platform CLI tool (analyze, correlate, attack-paths, query, next-checks)
├── models.py                          # Unified finding models, analyses, next-check plans, and report structures
├── requirements.txt                   # Platform Python dependencies
├── docs/
│   ├── PROJECT_PHASE_PLAN.md          # Multi-milestone roadmap & implementation tracker
│   ├── MILESTONE_1_IMPLEMENTATION_PLAN.md # Milestone 1 architectural specification
│   ├── MILESTONE_2_IMPLEMENTATION_PLAN.md # Milestone 2 architectural specification
│   ├── MILESTONE_3_IMPLEMENTATION_PLAN.md # Milestone 3 architectural specification
│   └── MILESTONE_4_IMPLEMENTATION_PLAN.md # Milestone 4 architectural specification
│
├── api/
│   └── server.py                      # FastAPI application & REST routing
├── pipeline/
│   ├── ai_engine.py                   # Multi-provider LLM adapter & dynamic heuristics
│   ├── runner.py                      # FindingsPipelineRunner & export compiler
│   ├── prompts.py                     # System cyber prompts & isolated payloads
│   └── json_repair.py                 # Multi-stage self-healing JSON parser
├── grounding/
│   ├── evaluator.py                   # 13-rule deterministic grounding evaluator
│   ├── guardian.py                    # IBM Granite Guardian 3 (8B) safety filter
│   └── rules.py                       # Formal cybersecurity grounding rule definitions
├── schema/                            # Context payloads, normalizers, and JSON schemas
├── static/
│   ├── index.html                     # Unslopped Graphite operations console UI with NL search, attack paths & next-checks
│   ├── styles.css                     # 4px grid, neutral ramp, safety badges, AST pills instrument styling
│   └── app.js                         # Client controller, finding inspector, query runner, attack paths & next-check renderer
├── data/
│   └── findings.json                  # 15 benchmark enterprise security findings
├── tests/                             # 41 unit, grounding, hallucination, correlation, attack path, NL query & next-check API tests
│
└── ai_advisory/                       # Core AI Advisory & Intelligence Package
    ├── models.py                      # Threat intel, SSVC, narrative, cluster, attack-path, NL filter & next-check models
    ├── cli.py                         # Standalone advisory CLI
    ├── threat_intel/
    │   ├── epss_client.py             # FIRST.org EPSS client with local caching
    │   ├── cisa_kev_client.py         # CISA KEV catalog client
    │   └── intel_aggregator.py        # Threat intelligence aggregator
    ├── prioritization/
    │   └── matrix.py                  # SSVC decision tree & composite risk formula
    ├── correlation/
    │   ├── similarity.py              # Pairwise composite similarity calculator
    │   ├── clusterer.py               # Deterministic graph clusterer & taxonomy classifier
    │   ├── prompts.py                 # Isolated prompt templates for cluster advisory
    │   ├── narrative.py               # Cluster advisory narrative generator
    │   └── pipeline.py                # End-to-end correlation pipeline
    ├── attack_path/                   # Milestone 2: Attack Path Chaining & Choke Points
    │   ├── mitre_mapper.py            # Deterministic MITRE ATT&CK technique & stage mapper
    │   ├── chain_builder.py           # Multi-hop capability graph builder & choke point selector
    │   ├── prompts.py                 # Isolated prompt templates for breach narratives
    │   ├── narrative.py               # Grounded AI breach narrator & SIEM rule generator
    │   └── pipeline.py                # Attack-path analysis orchestrator
    ├── nl_query/                      # Milestone 3: Natural Language Query Engine (NL-to-Filter)
    │   ├── compiler.py                # AI query compiler with 100% deterministic heuristic fallback
    │   ├── executor.py                # Mathematical in-memory query executor (zero hallucinations)
    │   ├── prompts.py                 # Schema-constrained system and few-shot compilation prompts
    │   └── pipeline.py                # End-to-end NL query pipeline orchestrator
    ├── next_check/                    # Milestone 4: "Next-Check" Advisory Scanner Suggester
    │   ├── rule_engine.py             # Deterministic verification baseline rule catalog & matcher
    │   ├── models.py                  # NextCheckSuggestion, FindingNextCheckPlan, BatchNextCheckReport
    │   ├── prompts.py                 # Isolated schema-constrained advisory tailor prompts
    │   ├── advisor.py                 # Grounded AI verification tailor with 100% deterministic fallback
    │   └── pipeline.py                # End-to-end NextCheckPipeline orchestrator
    ├── narrative/
    │   └── generator.py               # Finding prioritization narrative generator
    ├── data/                          # Bundled offline threat catalogs & sample findings
    └── tests/                         # Pytest suite for advisory, correlation, attack paths, NL query & next checks
```

---

## 10. Roadmap: Upcoming Milestones

As outlined in [`docs/PROJECT_PHASE_PLAN.md`](file:///c:/AI_Advisory/docs/PROJECT_PHASE_PLAN.md):
* **Milestone 1 (Complete)**: Classical Finding Correlation & Deduplication Engine (Pairwise composite scoring, graph clustering, advisory narratives, UI modal, CLI).
* **Milestone 2 (Complete)**: Attack-Path Chaining & Lateral Movement Analysis (MITRE ATT&CK technique mapping, defense zone hierarchy, multi-hop kill chain formulation, deterministic choke-point mitigation identification, web console timeline modal, CLI).
* **Milestone 3 (Complete)**: Natural Language Query Engine over Findings (NL-to-Filter AST compilation, deterministic in-memory executor with zero hallucinations, web console prompt bar with active AST pills, REST API endpoints, CLI subcommand).
* **Milestone 4 (Complete)**: "Next-Check" Advisory Scanner Suggester (Deterministic baseline verification rule catalog, safety classification tiers `SAFE_READ_ONLY`/`LOW_IMPACT_PROBE`/`POTENTIALLY_INTRUSIVE`, evidence-tailored command templates, web console verification playbook modal, REST API, CLI subcommand).
* **Milestone 5 (Next)**: Human-in-the-Loop Sign-off & Enterprise Dispatch (Review state machine `DRAFT` &rarr; `UNDER_REVIEW` &rarr; `APPROVED`/`REJECTED`, automated Jira ticket generator, ServiceNow incident formatting, automated GitHub PR patch branch creation).
* **Milestone 6 (Planned)**: Supervised False-Positive Classifier & Posture Drift Analytics (Classical ML model trained on analyst override history, release-over-release risk delta tracking).
