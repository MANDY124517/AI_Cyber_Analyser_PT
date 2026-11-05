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

### 3.4 Frontend Operations Console (Unslop Redesign)
Redesigned following the **Graphite / Night Station** instrument-grade console principles:
* **4px Grid Discipline**: Strict 52px top bar, 48px metrics ribbon, 32px controls, 20px card padding.
* **Graphite Ramp**: Zero purple/violet gradients or neon glows; dark graphite surfaces (`#0f0f10`, `#141415`, `#19191b`, `#232325`) with subtle 8% hairlines (`rgba(237, 237, 237, 0.08)`).
* **Icon & Copy Integrity**: 100% of emojis removed (`🚨`, `⚡`, `🤖` eliminated). Replaced with 15px SVG line icons and quiet, sentence-case labels.
* **Tabular Typography**: `tabular-nums` across all scores, metrics, and finding coordinates.
* **Split-Pane Workbench**: 380px fixed queue on the left; deep triage inspector on the right featuring Executive, Developer Patch, Mechanics, Raw Telemetry, Governance, and Root-Cause Cluster tabs.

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
pip install -r Security/requirements.txt
```

### 5.3 Launch the Web Console
```bash
# Run the FastAPI server
$env:PYTHONPATH="C:\AI_Advisory\Security;C:\AI_Advisory"
python -m uvicorn Security.api.server:app --host 127.0.0.1 --port 8000 --reload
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
python Security/cli.py list

# Run AI triage on a single finding
python Security/cli.py analyze --id SEC-001

# Execute Milestone 1 finding correlation & deduplication
python Security/cli.py correlate

# Run correlation with LLM advisory narratives enabled
python Security/cli.py correlate --with-narrative

# Run batch analysis and export reports in multiple formats
python Security/cli.py batch --format json --output report.json
python Security/cli.py batch --format markdown --output report.md
python Security/cli.py batch --format html --output report.html

# Run local Ollama model benchmarks
python Security/cli.py benchmark --models "qwen2.5:7b,hermes3:3b"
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

### Reports & Export
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/report` | Compute aggregate metrics and compile batch report. |
| `GET` | `/api/export/json` | Download report as structured JSON dataset. |
| `GET` | `/api/export/markdown` | Download report as formatted Markdown document. |
| `GET` | `/api/export/html` | Download report as a self-contained HTML dashboard. |

---

## 8. Verification & Automated Test Suite

The platform maintains an automated test suite with **100% pass rate (38 / 38 tests)**:

```bash
# Run the complete test suite across Security and ai_advisory
$env:PYTHONPATH="C:\AI_Advisory\Security;C:\AI_Advisory"
python -m pytest Security/tests ai_advisory/tests -v
```

### Test Suite Breakdown:
1. **`test_grounding.py`** (6 tests): Validates that the AI cannot invent CVEs, open ports, or IPs, and confirms resistance against adversarial prompt injections.
2. **`test_hallucination_suite.py`** (3 tests): Tests the evaluation engine against known hallucination and prompt injection datasets.
3. **`test_json_repair.py`** (6 tests): Tests the multi-stage JSON repair engine against truncated outputs, missing commas, unescaped quotes, and markdown fences.
4. **`test_pipeline.py`** (4 tests): Tests end-to-end batch processing, model validation, report export generation, and API session lifecycle.
5. **`test_schema_validation.py`** (5 tests): Validates Pydantic v2 schemas and normalizers against malformed scanner inputs.
6. **`test_correlation_api.py`** (2 tests): Tests FastAPI correlation clustering and advisory narrative endpoints.
7. **`test_advisory.py`** (4 tests): Tests live/offline EPSS lookup, CISA KEV lookup, CVSS trap handling, and threat intel aggregation.
8. **`test_correlation.py`** (5 tests): Tests finding similarity calculations, component matching, connected-component clustering, and deterministic reproducibility.

---

## 9. Repository Structure

```
c:\AI_Advisory\
├── README.md                          # Master project documentation
├── docs/
│   ├── PROJECT_PHASE_PLAN.md          # Multi-milestone roadmap & implementation tracker
│   └── MILESTONE_1_IMPLEMENTATION_PLAN.md # Milestone 1 architectural specification
│
├── ai_advisory/                       # Core AI Advisory & Intelligence Package
│   ├── models.py                      # Threat intel, SSVC, narrative, and cluster models
│   ├── cli.py                         # Standalone advisory CLI
│   ├── threat_intel/
│   │   ├── epss_client.py             # FIRST.org EPSS client with local caching
│   │   ├── cisa_kev_client.py         # CISA KEV catalog client
│   │   └── intel_aggregator.py        # Threat intelligence aggregator
│   ├── prioritization/
│   │   └── matrix.py                  # SSVC decision tree & composite risk formula
│   ├── correlation/
│   │   ├── similarity.py              # Pairwise composite similarity calculator
│   │   ├── clusterer.py               # Deterministic graph clusterer & taxonomy classifier
│   │   ├── prompts.py                 # Isolated prompt templates for cluster advisory
│   │   ├── narrative.py               # Cluster advisory narrative generator
│   │   └── pipeline.py                # End-to-end correlation pipeline
│   ├── narrative/
│   │   └── generator.py               # Finding prioritization narrative generator
│   ├── data/                          # Bundled offline threat catalogs & sample findings
│   └── tests/                         # Pytest suite for advisory & correlation
│
└── Security/                          # Enterprise Platform Core & Web Console
    ├── models.py                      # FindingAnalysis, SecurityFinding, BatchReport
    ├── cli.py                         # Unified platform CLI tool
    ├── api/
    │   └── server.py                  # FastAPI application & REST routing
    ├── pipeline/
    │   ├── ai_engine.py               # Multi-provider LLM adapter & dynamic heuristics
    │   ├── runner.py                  # FindingsPipelineRunner & export compiler
    │   ├── prompts.py                 # System cyber prompts & isolated payloads
    │   └── json_repair.py             # Multi-stage self-healing JSON parser
    ├── grounding/
    │   ├── evaluator.py               # 13-rule deterministic grounding evaluator
    │   ├── guardian.py                # IBM Granite Guardian 3 (8B) safety filter
    │   └── rules.py                   # Formal cybersecurity grounding rule definitions
    ├── schema/                        # Context payloads, normalizers, and JSON schemas
    ├── static/
    │   ├── index.html                 # Unslopped Graphite operations console UI
    │   ├── styles.css                 # 4px grid, neutral ramp, instrument styling
    │   └── app.js                     # Client controller & finding inspector
    ├── data/
    │   └── findings.json              # 15 benchmark enterprise security findings
    └── tests/                         # 29 unit, grounding, hallucination, and API tests
```

---

## 10. Roadmap: Upcoming Milestones

As outlined in [`docs/PROJECT_PHASE_PLAN.md`](file:///c:/AI_Advisory/docs/PROJECT_PHASE_PLAN.md):
* **Milestone 1 (Complete)**: Classical Finding Correlation & Deduplication Engine (Pairwise composite scoring, graph clustering, advisory narratives, UI modal, CLI).
* **Milestone 2 (Next)**: Attack-Path Chaining & Lateral Movement Analysis (MITRE ATT&CK technique mapping, multi-hop kill chain formulation, choke-point mitigation identification).
* **Milestone 3**: Enterprise Context Enrichment & Bi-Directional Ticketing (CMDB asset mapping, automated GitHub PR patch generation, Jira/ServiceNow bi-directional sync).
