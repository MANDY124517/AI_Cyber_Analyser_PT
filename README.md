# 🛡️ CyberTriage AI: Evidence-Based Security Finding Intelligence & Advisory Platform

> **Comprehensive System Documentation & Technical Blueprint**  
> *A deterministic, schema-enforced security finding intelligence platform featuring real-world threat enrichment (EPSS/KEV), mathematical SSVC risk prioritization, graph-based finding correlation & deduplication (Milestone 1), attack-path chaining and choke-point lateral movement modeling (Milestone 2), natural language query engine / NL-to-Filter AST (Milestone 3), "Next-Check" advisory scanner verification suggester with strict safety tiers (Milestone 4), MITRE ATT&CK next-check suggester, strongly-typed Priority enum, token-based API authentication & access control, dual-engine hallucination defense (IBM Granite Guardian 3), multi-provider LLM support (Gemini, OpenAI, Anthropic, Ollama, and 100% offline resilient heuristics), automated CI test discovery, and an instrument-grade operations console.*

---

## 1. Executive Summary & Problem Statement

### 1.1 The Industry Problem
Modern enterprise security operations face an overwhelming volume of alerts. Vulnerability management tools (SAST, DAST, SCA, CSPM, and Cloud SIEMs) generate thousands of disparate alerts that suffer from three systemic failures:
1. **Context Fragmentation for Developers**: Scanner outputs provide raw dumps without explaining root-cause code mechanics, leading to developer friction, misdiagnosed fixes, and slow remediation cycles.
2. **Missing Threat Context for Leadership**: Traditional CVSS scores measure theoretical severity in a vacuum, failing to account for whether an exploit is actively weaponized in the wild (CISA KEV) or has high real-world exploitation probability (FIRST.org EPSS).
3. **The Chatbot Anti-Pattern**: Free-form AI chatbots fail in automated pipelines because their unstructured responses hallucinate facts, invent fake CVEs/ports, cannot be integrated into CI/CD or ticketing pipelines, and are vulnerable to prompt injection (OWASP LLM01:2025).

### 1.2 How CyberTriage AI Solves It
**CyberTriage AI** bridges this gap by enforcing an architectural split between **deterministic verdict ownership** and **schema-constrained advisory AI**:
- Ingests raw scanner telemetry and normalizes it into strongly-typed Pydantic v2 schemas.
- Enriches findings with live real-world threat intelligence (EPSS 30-day exploit probability and CISA KEV active weaponization).
- Calculates deterministic risk scores and CISA Stakeholder-Specific Vulnerability Categorization (SSVC) priority bands (`P0 - Immediate Action`, `P1 - High Priority Patch`, `P2 - Scheduled Fix`, `P3 - Informational`).
- Employs an advisory AI layer that produces dual-audience abstractions: an executive brief for leadership, and verified code diffs with remediation playbooks for developers.
- Defends against hallucinations using a 13-rule deterministic grounding evaluator and IBM Granite Guardian 3 (8B) safety verification.

```text
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│                              DETERMINISTIC VERDICT CORE                                 │
│  Scanner Telemetry  ─►  EPSS/KEV Intel  ─►  SSVC Matrix  ─►  Graph Cluster (M1)         │
│  Attack Graph (M2)  ─►  AST Filter (M3) ─►  Baseline Verification Rules & Safety (M4)   │
└───────────────────────────────────────────┬─────────────────────────────────────────────┘
                                            │ Verified Evidence, Rules & Mathematical Scores
                                            ▼
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│                               AI ADVISORY LAYER (Strict)                                │
│  Root-Cause Differ  ─►  Executive Brief  ─►  Unified Cluster Remediation (M1)           │
│  Breach Walkthrough (M2) ─► NL Query AST (M3) ─► Tailored Verification Playbooks (M4)   │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Core Architecture & Pipeline Design

### 2.1 The Architectural Paradigm: Deterministic Ownership, Advisory AI
The platform's core differentiator — **proving exploitability, prioritization, attack graphs, and verification checks with deterministic evidence** — dictates the fundamental architectural split:
* **The Deterministic Engine** owns:
  - Finding normalization and schema validation (`schema/normalizer.py`, `models.py`)
  - Real-world threat intelligence ingestion (`ai_advisory/threat_intel/`)
  - Mathematical risk scoring and CISA SSVC decision-tree categorization (`ai_advisory/prioritization/matrix.py`)
  - Pairwise similarity calculation and graph connected-components clustering (`ai_advisory/correlation/clusterer.py`)
  - MITRE ATT&CK kill-chain mapping, defense zone traversal, and choke-point isolation (`ai_advisory/attack_path/chain_builder.py`)
  - Structured query evaluation and mathematical in-memory AST filtering (`ai_advisory/nl_query/executor.py`)
  - Baseline verification rule matching, port extraction, and authoritative safety rating enforcement (`ai_advisory/next_check/rule_engine.py`)
  - Grounding policy evaluation and hallucination detection (`grounding/evaluator.py`)
* **The AI Layer** sits **strictly on top as an advisory layer**:
  - Explains root-cause code mechanics to developers
  - Synthesizes non-technical executive briefs for CISOs and leadership
  - Narrates why a finding ranks at its priority tier citing proven telemetry
  - Formulates single-point unified remediation strategies across correlated finding clusters
  - Crafts multi-hop breach narratives and SIEM hunting rules along validated kill chains
  - Translates natural language queries into typed AST filter clauses
  - Tailors baseline verification command templates to target asset telemetry
  - **Never** fabricates verdicts, alters mathematical scores, weakens safety ratings, or executes unproven actions

### 2.2 System Architecture & End-to-End Pipeline Map

```mermaid
graph TD
    subgraph Ingestion["1. Multi-Source Ingestion & Normalization"]
        RawFindings["Raw Scanner Telemetry<br/>(Trivy, OWASP ZAP, Snyk, CSPM)"]
        Normalizer["SecurityEngineNormalizer<br/>(schema/normalizer.py)"]
        Sanitizer["Secret & PII Masking Filter"]
    end

    subgraph DeterministicCore["2. Deterministic Intelligence & Prioritization"]
        EPSS["FIRST.org EPSS Client<br/>(30-day exploit probability)"]
        KEV["CISA KEV Catalog Client<br/>(Active weaponization flag)"]
        ThreatAggregator["ThreatIntelAggregator<br/>(ai_advisory/threat_intel/)"]
        PrioritizationMatrix["SSVC Decision Tree & Risk Matrix<br/>(ai_advisory/prioritization/matrix.py)"]
    end

    subgraph CorrelationEngine["3. Milestone 1: Finding Correlation & Deduplication"]
        SimilarityCalc["Composite Similarity Engine<br/>(CVE + Component + Category + Asset)"]
        GraphClusterer["Graph Connected-Components Clusterer<br/>(ai_advisory/correlation/clusterer.py)"]
        ClusterTaxonomy["Root-Cause Taxonomy Classifier<br/>(Package / Ingress / Codebase / Cloud)"]
    end

    subgraph AttackPathEngine["4. Milestone 2: Attack-Path Chaining & Choke Points"]
        MitreMapper["Deterministic MITRE ATT&CK Mapper<br/>(ai_advisory/attack_path/mitre_mapper.py)"]
        ChainBuilder["Graph Traversal & Capability Engine<br/>(ai_advisory/attack_path/chain_builder.py)"]
        ChokePointSelector["Deterministic Choke Point Isolation<br/>(Maximum Downstream Collapse)"]
    end

    subgraph NLQueryEngine["5. Milestone 3: Natural Language Query Engine"]
        QueryCompiler["NL-to-Filter AST Compiler<br/>(ai_advisory/nl_query/compiler.py)"]
        QueryExecutor["Deterministic In-Memory Executor<br/>(ai_advisory/nl_query/executor.py)"]
    end

    subgraph NextCheckEngine["6. Milestone 4: Next-Check Advisory Suggester"]
        RuleCatalog["OWASP / CIS / NIST Rule Catalog<br/>(ai_advisory/next_check/rule_engine.py)"]
        RuleMatcher["Port & Telemetry Rule Matcher<br/>(extract_port_from_endpoint)"]
        AdvisorEngine["Authoritative Safety Enforcer<br/>(ai_advisory/next_check/advisor.py)"]
    end

    subgraph AdvisoryLayer["7. Schema-Constrained AI Advisory"]
        IsolatedPrompts["Prompt Isolation Boundary<br/>(pipeline/prompts.py)"]
        LLMBackends["Multi-Model Adapter<br/>(Gemini, OpenAI, Anthropic, Ollama, Offline)"]
        JSONRepair["Multi-Stage Self-Healing JSON Parser<br/>(pipeline/json_repair.py)"]
        NarrativeGen["Advisory Narrative Generator<br/>(ai_advisory/narrative/generator.py)"]
        ClusterNarrator["Cluster Advisory Narrator<br/>(ai_advisory/correlation/narrative.py)"]
        PathNarrator["Breach Scenario Narrator<br/>(ai_advisory/attack_path/narrative.py)"]
    end

    subgraph GroundingSafety["8. Safety, Grounding & Anti-Hallucination"]
        RuleEngine["13 Grounding Rules Evaluator<br/>(grounding/evaluator.py)"]
        GraniteGuardian["IBM Granite Guardian 3 (8B)<br/>(Dual-Engine Safety & Anti-Jailbreak)"]
    end

    subgraph Interfaces["9. Presentation & Delivery"]
        Console["Instrument Operations Console<br/>(static/index.html, styles.css, app.js)"]
        FastAPI_Server["REST API Endpoints<br/>(api/server.py)"]
        CLI_Tool["Unified Rich Terminal CLI<br/>(cli.py)"]
        ReportExports["Batch Export Engine<br/>(JSON, Markdown, HTML)"]
    end

    RawFindings --> Normalizer
    Normalizer --> Sanitizer
    Sanitizer --> ThreatAggregator
    EPSS --> ThreatAggregator
    KEV --> ThreatAggregator
    ThreatAggregator --> PrioritizationMatrix
    PrioritizationMatrix --> SimilarityCalc
    SimilarityCalc --> GraphClusterer
    GraphClusterer --> ClusterTaxonomy

    PrioritizationMatrix --> MitreMapper
    MitreMapper --> ChainBuilder
    ChainBuilder --> ChokePointSelector

    PrioritizationMatrix --> QueryExecutor
    PrioritizationMatrix --> RuleMatcher

    PrioritizationMatrix --> IsolatedPrompts
    ClusterTaxonomy --> ClusterNarrator
    ChokePointSelector --> PathNarrator
    RuleMatcher --> AdvisorEngine

    IsolatedPrompts --> LLMBackends
    LLMBackends --> JSONRepair
    JSONRepair --> NarrativeGen
    LLMBackends --> QueryCompiler
    QueryCompiler --> QueryExecutor

    NarrativeGen --> RuleEngine
    ClusterNarrator --> RuleEngine
    PathNarrator --> RuleEngine
    AdvisorEngine --> RuleEngine
    RuleEngine --> GraniteGuardian

    GraniteGuardian --> Console
    GraniteGuardian --> FastAPI_Server
    GraniteGuardian --> CLI_Tool
    GraniteGuardian --> ReportExports
```

### 2.3 The 7 Core Intelligence Dimensions + Multi-Milestone Enrichments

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
| **+** | **Root-Cause Cluster** | `cluster` | Milestone 1 root-cause group, deduplicated blast radius, and unified fix. |
| **+** | **Attack Paths** | `attack_paths` | Milestone 2 kill-chain progression, lateral pivot role, and choke point impact. |
| **+** | **Next Checks** | `next_checks` | Milestone 4 tailored verification commands, safety tiers, and indicators. |

---

## 3. Implemented Subsystems & Milestone Deep-Dive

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
  - Evaluates CISA SSVC decision bands (`ACT`, `ATTEND`, `TRACK_STAR`, `TRACK`), assigning standardized priority bands (`P0 - Immediate Action`, `P1 - High Priority Patch`, `P2 - Scheduled Fix`, `P3 - Informational`) with explicit remediation SLA hours.
  - **Weighted Composite Score Formula**:

$$\text{Composite Risk Score} = (\text{Impact} \times 0.30) + (\text{Real-World Exploit} \times 0.40) + (\text{Exposure} \times 0.20) + (\text{Asset Criticality} \times 0.10)$$

* **Schema-Constrained Advisory Narratives (`ai_advisory/narrative/generator.py`)**:
  - Translates the mathematical justification into an executive headline and stakeholder rationale.

### 3.3 Finding Correlation & Deduplication Engine (Milestone 1)
Addresses finding overload across large infrastructure fleets:
* **Pairwise Composite Similarity (`ai_advisory/correlation/similarity.py`)**:
  - Evaluates pairs of findings deterministically:
    - Shared CVE Identifier: `→ 1.0` (definitive match)
    - Shared affected component/library: `→ 0.60`
    - Shared asset + category: `→ 0.45`
    - Shared endpoint pattern: `→ 0.30`
  - Distinguishes file paths from package coordinates, preserving full path identity.
* **Graph Connected-Components Clusterer (`ai_advisory/correlation/clusterer.py`)**:
  - Builds an adjacency graph where similarity exceeds the threshold (`≥ 0.60`) and extracts connected components.
  - Employs zero non-deterministic clustering; identical input datasets always yield identical cluster topologies.
  - Employs deterministic frequency tie-breakers (`-count, str(item)`) ensuring order-invariant representative selection.
  - Automatically classifies root-cause taxonomy:
    - `SHARED_VULNERABLE_PACKAGE`: Same library version (e.g. Log4j across 40 hosts)
    - `COMMON_EXPOSED_SERVICE`: Fleet-wide exposed ports (e.g. unauthenticated Redis/Docker)
    - `SYSTEMIC_VULNERABILITY_POLICY`: Fleet policy drift (e.g. open S3 buckets, weak TLS ciphers)
    - `SHARED_CODEBASE_FLAW`: Framework router/middleware flaw across multiple endpoints
* **Generative AI Cluster Narrator (`ai_advisory/correlation/narrative.py`)**:
  - Formulates a **Single Unified Remediation Strategy** (patch once at root to clear all alerts).
  - Calculates fleet-wide deduplicated blast radius and explains the underlying shared mechanism.
  - Multi-provider support (Gemini, OpenAI, Anthropic, Ollama, and offline heuristic) with semaphore-bounded async concurrency.
* **Noise Reduction Telemetry**:

$$\text{Alert Noise Reduction (\%)} = \frac{\text{Total Raw Alerts} - \text{Total Correlated Clusters}}{\text{Total Raw Alerts}} \times 100$$

### 3.4 Attack-Path Chaining & Lateral Movement Engine (Milestone 2)
Synthesizes isolated vulnerabilities into realistic, multi-hop adversary attack graphs:
* **Deterministic MITRE ATT&CK Mapping (`ai_advisory/attack_path/mitre_mapper.py`)**:
  - Aligns findings against the Cyber Kill Chain (`INITIAL_ACCESS`, `EXECUTION`, `CREDENTIAL_ACCESS`, `LATERAL_MOVEMENT`, `COLLECTION`, `EXFILTRATION`, `IMPACT`).
  - Standard MITRE technique assignment (`T1190`, `T1059`, `T1552`, `T1078`, `T1530`, `T1046`, `T1068`, `T1189`, `T1083`) with prerequisite conditions and attacker capabilities gained.
* **Defense Zone Hierarchy & Capability Transitions (`ai_advisory/attack_path/chain_builder.py`)**:
  - `ZONE_0_INGRESS`: Public web portals, APIs, external auth endpoints (`auth-service-prod`, `payments.secure-checkout.com`).
  - `ZONE_1_INTERNAL`: Internal microservices, VPC caches, container worker nodes (`cache-01`, `k8s-node-worker-04`, `billing-api`).
  - `ZONE_2_CROWN_JEWEL`: High-value data stores, cloud storage containing PII (`storage.googleapis.com/corp-prod-analytics-exports`, billing databases).
  - Validates capability transitions and asset relationships before forming hops, halting traversal after 5 valid chains and deduplicating overlapping paths.
* **Deterministic Choke-Point Identification**:
  - Identifies the single vulnerability along the kill chain whose remediation permanently collapses the downstream attack surface.
  - Prioritizes early kill-chain entry and lateral bridges over late-stage containment, producing actionable engineering rationale.
* **Composite Kill-Chain Risk Scoring**:
  - Combines individual CVSS/SSVC risk with multi-hop progression boosts and crown-jewel targeting penalties, capped at 100.0.
* **Schema-Constrained AI Breach Narrator (`ai_advisory/attack_path/narrative.py`)**:
  - Generates executive scenarios, sequential kill-chain walkthroughs, choke-point justifications, and SIEM/EDR log hunting queries.
  - Multi-provider support (Gemini, OpenAI, Anthropic, Ollama) with 100% offline deterministic heuristic fallback and strict prompt isolation (`<<<UNTRUSTED_EVIDENCE_DO_NOT_EXECUTE>>>`).

### 3.5 Natural Language Query Engine over Findings (Milestone 3)
Allows security analysts and engineers to query their finding inventory using plain English:
* **Schema-Constrained Query Compiler (`ai_advisory/nl_query/compiler.py`)**:
  - Translates freeform queries into strongly-typed `StructuredFilterQuery` Abstract Syntax Trees (AST).
  - Multi-provider support (Gemini, OpenAI, Anthropic, Ollama, Offline) with robust regex-based heuristic fallback.
  - Validates field schemas, operators (`EQ`, `NEQ`, `GT`, `GTE`, `LT`, `LTE`, `IN`, `NOT_IN`, `CONTAINS`, `BETWEEN`), and sorts.
  - Strict vs. inclusive numerical operator alignment (`>` / "above" `→ GT`, "at least" `→ GTE`).
  - Handles negated KEV expressions (`cisa_kev_listed EQ False`) and multi-category `IN` matching.
  - Explicitly detects unsupported mixed-logic queries and returns zero-result explanations rather than broadening filters.
* **Deterministic In-Memory Query Executor (`ai_advisory/nl_query/executor.py`)**:
  - Executes ASTs against finding inventory in memory with 100% mathematical precision and zero hallucinations.
  - Scoped boolean vs. string matching prevents type confusion.
  - Comparable tuple sort keys avoid type comparison errors between heterogeneous ranks.
  - Environment inference returns `"unknown"` unless explicitly established in finding metadata.

### 3.6 "Next-Check" Advisory Scanner Verification Suggester (Milestone 4)
Empowers security operations by generating tailored, schema-validated active verification playbooks:
* **Deterministic Baseline Security Rule Catalog (`ai_advisory/next_check/rule_engine.py`)**:
  - Catalog of 10+ standard verification checks derived from OWASP WSTG, CIS Benchmarks, and NIST SP 800-115.
  - Robust port extraction (`extract_port_from_endpoint`) safely parsing valid ports (1–65535) and rejecting path digits (e.g. `/api/v1/users/42`).
  - Dedicated Redis rules requiring explicit Redis telemetry, separate SSH (port 22) vs. TLS (port 443) cipher rules, and non-intrusive generic service banner probing.
* **Authoritative 3-Tier Safety Classification**:
  - `SAFE_READ_ONLY`: Passive configuration audits and headers inspection (no risk to availability).
  - `LOW_IMPACT_PROBE`: Benign active probes and version queries (e.g., `redis-cli INFO`, `git status`).
  - `POTENTIALLY_INTRUSIVE`: Boundary manipulation or active injection checks requiring explicit human authorization.
  - **Inviolable Invariant**: LLM responses cannot weaken safety ratings or clear authorization flags; authoritative metadata is strictly restored from the baseline catalog.
* **Evidence-Tailored Advisory Suggester (`ai_advisory/next_check/advisor.py`)**:
  - Injects target assets, resolved ports, base URLs, parameters, and access keys into verification command templates.
  - Shell injection defense: inputs are thoroughly sanitized (`_sanitize_for_command`) before command interpolation.
  - Dynamic IDOR preceding-ID derivation (`_derive_id_minus_1`) decrementing terminal path segments or providing explicit manual placeholders.
  - Multi-provider support (Gemini, OpenAI, Anthropic, Ollama) with 100% offline deterministic fallback.

### 3.7 Frontend Operations Console (Unslop Instrument Grade)
Designed following the **Graphite / Night Station** instrument-grade console principles:
* **4px Grid Discipline**: Strict 52px top bar, 48px metrics ribbon, 32px controls, 20px card padding.
* **Graphite Ramp**: Zero purple/violet gradients or neon glows; dark graphite surfaces (`#0f0f10`, `#141415`, `#19191b`, `#232325`) with subtle 8% hairlines (`rgba(237, 237, 237, 0.08)`).
* **Icon & Copy Integrity**: 100% of emojis removed. Replaced with 15px SVG line icons and quiet, sentence-case labels.
* **Tabular Typography**: `tabular-nums` across all scores, metrics, and finding coordinates.
* **Split-Pane Workbench**: 380px fixed queue on the left; deep triage inspector on the right featuring Executive, Developer Patch, Mechanics, Raw Telemetry, Governance, Root-Cause Cluster, Attack Paths, and Next Checks tabs.
* **Natural Language Query Bar**: Interactive query bar with real-time AST pill visualization, execution latency, and interpretation feedback.
* **Interactive Attack Paths Modal**: Hop timelines (`Step 1 ──► Step 2 ──► Step 3`), clickable node navigation, deterministic choke point banners, and SIEM hunting rules.
* **Next-Check Verification Playbook Modal**: Filterable verification playbooks by safety tier, command preview, expected indicators, and rationale.
* **High-DPI / 200% Zoom Responsive Layout**: Fully scrollable `.top-actions` and `.inspector-tabs-bar` with `flex-shrink: 0` ensuring buttons and tabs remain fully accessible at 1280px / 200% zoom.
* **Anti-XSS DOM Generation**: Strict element creation, `textContent` binding, and event listeners; zero inline `onclick` string interpolation.
* **Race Condition Protection**: Request sequence tokens (`nlQuerySeq`) and selection synchronization guards (`findingId === selectedFindingId`) eliminate stale data overwriting inspector tabs.

### 3.8 Token-Based API Authentication & Access Control (Security Hardening)
To prevent unauthorized access to sensitive vulnerability telemetry and triage triggers, the platform enforces token-based authentication across all REST endpoints (`api/auth.py`):
* **Dual Header Support**: Accepts authentication via standard `Authorization: Bearer <token>` or custom `X-API-Key: <token>` HTTP headers.
* **Constant-Time Comparison**: Protects against timing attacks using Python's `hmac.compare_digest` when verifying client tokens against `API_AUTH_TOKEN`.
* **Zero-Breaking-Change Developer Mode**: Defaults to `cybertriage-dev-token` if `API_AUTH_TOKEN` is unset in the environment, ensuring frictionless local execution while providing strict token enforcement when configured in production.
* **Public Health Probe**: Exposes an unauthenticated `/health` endpoint for Kubernetes/Docker liveness, readiness, and container orchestration probes.
* **Console Token Persistence**: The web console (`static/app.js`) features an authenticated `fetch` interceptor with local session persistence, providing prompt modals and authorization headers across all background API calls.

### 3.9 Strongly-Typed Priority Enum & MITRE ATT&CK Next-Check Suggester
Replacing brittle string comparisons and fragmented follow-up checks with type-safe security constructs:
* **Strongly-Typed `Priority` Enum (`ai_advisory/models.py`)**:
  - Replaces error-prone string handling (`"P0 - Critical"`, `"P1 - High"`) with a dedicated `Priority(str, Enum)` supporting `Priority.P0`, `Priority.P1`, `Priority.P2`, and `Priority.P3`.
  - Implements rich attributes: `.display_name` (e.g. `"P0 - Immediate Action"`), `.tier_label` (`"Immediate Action"`), `.rank` (0 to 3), and `.sort_weight`.
  - Built-in comparison operators (`<`, `<=`, `>`, `>=`) based on risk severity, allowing natural expressions like `finding.priority <= Priority.P1` across the pipeline runner, NL query executor, and grounding evaluators.
  - Transparent serialization: Inherits from `(str, Enum)` to ensure backwards-compatible JSON serialization.
* **MITRE ATT&CK Next-Check Suggester (`ai_advisory/next_check/suggester.py`)**:
  - Automatically recommends logical follow-up security scans based on discovered vulnerability techniques and exposed services.
  - Implements an authoritative catalog mapping MITRE ATT&CK techniques to deterministic verification checks:
    - *Exposed SSH (T1021.004 / T1110)* &rarr; `ssh-banner-grab` (Service banner audit) and `ssh-brute-force` (Authentication hardening test).
    - *SQL Injection (T1190)* &rarr; `sqlmap-safe-test` (Blind SQLi verification) and `db-error-disclosure` (Database error leak probe).
    - *Remote Code Execution (T1059)* &rarr; `rce-out-of-band-dns` (Out-of-band interaction probe) and `shell-command-injection` (Benign token echo).
    - *Cloud S3 Bucket Exposure (T1530)* &rarr; `s3-bucket-acl-check` (Public ACL audit) and `iam-privesc-audit` (Privilege boundary inspection).
  - Seamlessly wired into `pipeline/runner.py` to enrich every analyzed finding with actionable `next_checks`.

### 3.10 Codebase Typing, Static Analysis & CI Test Discovery
* **Pinned Dependencies (`requirements.txt`)**: All core library versions are strictly pinned (e.g. `fastapi==0.141.1`, `uvicorn[standard]==0.52.4`, `pydantic==2.13.5`, `pytest==9.1.1`, `rich==15.0.0`) to ensure deterministic builds and prevent supply-chain breaking changes.
* **Strict Type Hints & Docstring Coverage**: Complete typing annotations (`Optional`, `Dict`, `List`, `Any`, `Union`) and Google-style docstrings applied across normalizers (`schema/normalizer.py`), runners (`pipeline/runner.py`), AI engines, and grounding evaluators.
* **CI-Driven Pytest Architecture**: Configured `[tool.pytest.ini_options]` in `pyproject.toml`, added package markers via `tests/__init__.py`, and implemented a dedicated CI smoke test (`tests/test_smoke.py`).

---

## 4. Quick Start & Execution

### 4.1 Prerequisites
* Python 3.10+ (Tested through Python 3.14 on Windows, Linux, and macOS)
* Optional: Local [Ollama](https://ollama.com/) instance with `qwen2.5:7b` and `ibm/granite3-guardian:8b` (The platform includes 100% offline heuristic fallback if Ollama or API keys are not configured).

### 4.2 Environment Setup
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

### 4.3 Configure Authentication & Optional LLM Providers
Set your secure API authentication token and optional cloud LLM providers:
```bash
# API Authentication Token (Defaults to 'cybertriage-dev-token' for local dev if unset)
export API_AUTH_TOKEN="your-secret-production-token"

# Optional Cloud LLM Provider: gemini, openai, anthropic, ollama, offline
export LLM_PROVIDER=gemini
export GEMINI_API_KEY=your_key_here

# Or OpenAI:
export LLM_PROVIDER=openai
export OPENAI_API_KEY=your_key_here

# Or Anthropic:
export LLM_PROVIDER=anthropic
export ANTHROPIC_API_KEY=your_key_here

# Or Ollama (local):
export LLM_PROVIDER=ollama
export OLLAMA_HOST=http://127.0.0.1:11434

# Or 100% Offline (default fallback):
export LLM_PROVIDER=offline
```

### 4.4 Launch the Web Console
```bash
# Run the FastAPI server
python -m uvicorn api.server:app --host 127.0.0.1 --port 8000 --reload
```
Open **`http://127.0.0.1:8000`** in your browser:
* Explore the active findings queue and filter by severity or vulnerability category.
* Use the **Natural Language Query** bar to execute plain-English filters (e.g., *"Show critical findings in prod with EPSS > 40%"*).
* Click **"Root-Cause Clusters"** to view deduplicated clusters and alert noise reduction.
* Click **"Attack paths"** to inspect multi-hop kill chains and deterministic choke points.
* Select any finding to inspect tailored **Next-Check Verification Playbooks**.
* Open the **"Developer patch"** tab to view and copy syntax-checked code diffs.
* Configure or verify the API Auth Token via the top-bar status pill.

---

## 5. Command Line Interface (CLI) Guide

The unified CLI provides comprehensive terminal control over all platform subsystems:

```bash
# List all findings in queue with severity and asset metadata
python cli.py list

# Run AI triage on a single finding
python cli.py analyze --id SEC-001
python cli.py analyze --id SEC-001 --grounded --guardian

# Milestone 1: Finding correlation & deduplication
python cli.py correlate
python cli.py correlate --export correlation_report.json
python cli.py correlate --no-narrative

# Milestone 2: Attack-path chaining, lateral movement & choke-point analysis
python cli.py attack-paths
python cli.py attack-paths --export attack_paths_report.json
python cli.py attack-paths --no-narrative

# Milestone 3: Natural language queries over finding inventory
python cli.py query "Show critical findings in prod with EPSS > 40%"
python cli.py query "Find vulnerabilities listed on CISA KEV"
python cli.py query "Show top 5 findings by risk" --export query_results.json

# Milestone 4: "Next-Check" advisory scanner verification playbooks
python cli.py next-checks --id SEC-001
python cli.py next-checks --id SEC-001 --safe-only
python cli.py next-checks --all
python cli.py next-checks --all --safe-only
python cli.py next-checks --id SEC-005 --export next_checks_sec005.json

# Run batch analysis and export reports in multiple formats
python cli.py batch --format json --output report.json
python cli.py batch --format markdown --output report.md
python cli.py batch --format html --output report.html

# Run local Ollama model benchmarks
python cli.py benchmark --model "qwen2.5:7b" --suite all
```

---

## 6. How to Develop & Scale This for Production

To transition this standalone platform into an enterprise-grade, multi-tenant distributed service, follow this production scaling blueprint:

```mermaid
graph LR
    subgraph Sources["1. Security Tool Ingestion"]
        Snyk["Snyk / Dependabot"]
        Wiz["Wiz / Prisma Cloud"]
        Burp["Burp / ZAP DAST"]
        SIEM["Splunk / Sentinel"]
    end

    subgraph Streaming["2. Event Streaming Bus"]
        Kafka["Kafka / Cloud PubSub<br/>(Finding Ingestion Topic)"]
    end

    subgraph CoreCluster["3. Production AI Core"]
        FastAPI_Cluster["FastAPI Microservice Cluster<br/>(Gunicorn + Uvicorn Workers)"]
        RedisCache["Redis Cache<br/>(Deduplication & Prompt Cache)"]
        RAG["Enterprise Context RAG<br/>(Repo Codebase & CMDB Assets)"]
        LLMGateway["LiteLLM / vLLM Gateway<br/>(Load Balancing & Fallbacks)"]
    end

    subgraph Destinations["4. Actionable Enterprise Integrations"]
        Jira["Jira / ServiceNow Tickets<br/>(Auto-prioritized & Patched)"]
        GitHub["GitHub / GitLab Actions<br/>(Auto-Generated PR Patches)"]
        SOAR["SOAR Playbooks<br/>(Automated Containment)"]
    end

    Snyk --> Kafka
    Wiz --> Kafka
    Burp --> Kafka
    SIEM --> Kafka

    Kafka --> FastAPI_Cluster

    FastAPI_Cluster --> RedisCache
    RedisCache --> FastAPI_Cluster

    FastAPI_Cluster --> RAG
    RAG --> FastAPI_Cluster

    FastAPI_Cluster --> LLMGateway

    FastAPI_Cluster --> Jira
    FastAPI_Cluster --> GitHub
    FastAPI_Cluster --> SOAR
```

### Phase 1: Ingestion Pipelines & Event Streaming
- **Webhook & Event Connectors**: Build event-driven ingestion webhooks for scanners (Wiz, Prisma Cloud, Snyk, Checkmarx, CrowdStrike, AWS Security Hub).
- **Message Bus (Kafka / Cloud PubSub)**: Decouple finding ingestion from LLM processing with a durable message queue to handle traffic spikes during enterprise scans.
- **Finding Normalization Engine**: Map disparate scanner payloads (SARIF, CycloneDX, ASFF) into the unified `SecurityFinding` schema.

### Phase 2: Enterprise Context & Codebase RAG
- **Codebase Indexing**: Connect to enterprise Git repositories (GitHub/GitLab API) to locate the exact source file and function referenced in findings, enabling the LLM to generate 100% syntactically valid code patches matching repository conventions.
- **Asset CMDB / Ownership Mapping**: Query internal service catalogs (e.g. Backstage, ServiceNow CMDB) to automatically assign the ticket to the correct service owner and team.
- **SLA & Policy Enforcement**: Ingest corporate security SLAs to dynamically calculate remediation deadlines based on `suggested_priority`.

### Phase 3: High-Throughput LLM Gateway, Safety & Semantic Caching
- **Constrained Decoding / Structured Output**: Enforce JSON schema validation at the token generation layer (via OpenAI JSON Mode, Gemini Structured Outputs, or `outlines` / `instructor`).
- **Prompt & Response Caching**: Use Redis-backed semantic caching for identical package CVEs or common patterns to reduce LLM API costs by 60–80%.
- **Zero-Data-Retention & PII Scrubbing**: Run an inline PII/secret sanitizer (e.g. Microsoft Presidio) before forwarding finding evidence to external LLMs, or deploy private, self-hosted open-weights models (e.g. Llama 3 70B, DeepSeek-Coder, Mistral Large) on private clusters using `vLLM` or `TGI`.

### Phase 4: Bi-Directional Enterprise Workflow Integrations
- **Automated Pull Request (PR) Generator**: Use GitHub/GitLab App integrations to automatically create a branch and open a draft PR with the generated code patch (`code_sample_patch`).
- **Jira / ServiceNow Bi-Directional Sync**: Populate Jira issue descriptions with the `executive_summary`, add developer tasks with `developer_oriented_explanation`, and set ticket priority to `suggested_priority`.
- **SOAR Automated Containment**: Expose webhooks for SOAR platforms (Palo Alto XSOAR, Splunk SOAR, Tines) to execute `immediate_mitigation` steps (e.g., auto-deploying AWS WAF rules).

### Phase 5: Production Observability, Continuous Eval Benchmarking & Posture Drift
- **LLM Tracing & Telemetry**: Integrate OpenTelemetry and LangSmith/Langfuse to track latency, token usage, and cost per finding.
- **Automated Evaluation Suite**: Run daily continuous integration evaluations against the 15 benchmark findings to measure prompt regression, schema adherence, and patch accuracy across model updates.
- **Posture Drift Analytics**: Measure finding reduction over time, mean-time-to-remediate (MTTR), and alert noise suppression efficacy across release cycles.

---

## 7. REST API Reference

The platform exposes an OpenAPI-compliant REST API (`http://127.0.0.1:8000/docs`).

> [!NOTE]
> **Authentication Requirement**: All endpoints under `/api/*` require authentication via either `Authorization: Bearer <token>` or `X-API-Key: <token>`. The public `/health` endpoint is unauthenticated for container health checks.

### Core Endpoints & Health Probe
| Method | Endpoint | Auth Required | Description |
|---|---|---|---|
| `GET` | `/health` | No | System health and liveness probe for orchestrators and load balancers. |
| `GET` | `/api/findings` | Yes | Retrieve all active findings with enrichment state and next-check suggestions. |
| `GET` | `/api/findings/{id}` | Yes | Retrieve a single finding, threat intel, next checks, and AI analysis. |
| `POST` | `/api/findings/import` | Yes | Ingest an array of scanner findings JSON (invalidates cached reports). |
| `DELETE` | `/api/findings` | Yes | Clear all findings from active session (invalidates cached reports). |
| `DELETE` | `/api/findings/{id}` | Yes | Delete a specific finding by ID. |
| `POST` | `/api/analyze/{id}` | Yes | Run core AI triage on a finding. |
| `POST` | `/api/analyze-grounded/{id}` | Yes | Run triage with 13-rule grounding evaluation & Granite Guardian audit. |

### Milestone 1: Correlation & Deduplication
| Method | Endpoint | Auth Required | Description |
|---|---|---|---|
| `POST` | `/api/correlation/cluster` | Yes | Run fast graph-based finding correlation and deduplication. |
| `POST` | `/api/correlation/cluster-with-narrative` | Yes | Run clustering with AI-generated root-cause remediation narratives. |
| `GET` | `/api/correlation/clusters` | Yes | Retrieve latest correlation clusters and noise-reduction stats. |
| `GET` | `/api/correlation/clusters/{id}` | Yes | Retrieve details and constituent findings for a specific cluster. |

### Milestone 2: Attack Paths & Choke Points
| Method | Endpoint | Auth Required | Description |
|---|---|---|---|
| `POST` | `/api/attack-paths/generate` | Yes | Discover multi-hop attack paths, evaluate lateral movement, and compute choke points (`narrative=true|false`). |
| `GET` | `/api/attack-paths` | Yes | Retrieve the latest attack-path analysis report and critical paths. |
| `GET` | `/api/attack-paths/{path_id}` | Yes | Retrieve full details, hop sequence, choke point rationale, and AI breach narrative for a specific path. |

### Milestone 3: Natural Language Query Engine (NL-to-Filter)
| Method | Endpoint | Auth Required | Description |
|---|---|---|---|
| `POST` | `/api/query/natural-language` | Yes | Compile natural language queries into schema-constrained Filter ASTs and execute deterministically. |
| `POST` | `/api/query/structured` | Yes | Directly execute pre-compiled `StructuredFilterQuery` AST against active finding inventory. |
| `GET` | `/api/query/fields` | Yes | Retrieve filterable fields catalog, allowed operators, data types, and query examples. |

### Milestone 4: Next-Check Advisory Scanner Suggester
| Method | Endpoint | Auth Required | Description |
|---|---|---|---|
| `GET` | `/api/next-checks/rules` | Yes | Retrieve complete baseline security verification rules catalog. |
| `POST` | `/api/next-checks/plan/{finding_id}` | Yes | Generate prioritized next-check verification plan for a specific finding (`use_ai=true|false`). |
| `POST` | `/api/next-checks/batch` | Yes | Generate global verification playbook across all findings (`safe_only=true|false`). |

### Reports & Export
| Method | Endpoint | Auth Required | Description |
|---|---|---|---|
| `GET` | `/api/report` | Yes | Compute aggregate metrics and compile batch report. |
| `GET` | `/api/export/json` | Yes | Download report as structured JSON dataset. |
| `GET` | `/api/export/markdown` | Yes | Download report as formatted Markdown document. |
| `GET` | `/api/export/html` | Yes | Download report as a self-contained HTML dashboard. |

---

## 8. Automated Verification & Test Suite

The platform maintains an automated test suite with **102 tests** (97 passing in offline CI, 5 live-network/LLM benchmarks), configured for discovery via `pyproject.toml`:

```bash
# Run the complete test suite across unit, integration, and advisory modules
python -m pytest tests ai_advisory/tests -v

# Run offline/deterministic tests only (excluding live LLM benchmarks)
python -m pytest -v -k "not with_narratives and not test_ai_pipeline_reasoning and not test_batch_report_and_exports and not test_api_lifecycle"
```

### Complete Test Suite Breakdown (102 Tests across 18 Test Suites):
1. **`tests/test_auth.py`** (8 tests): Validates Bearer and X-API-Key token authorization, 401 Unauthorized handling for missing/invalid tokens, constant-time verification, public `/health` bypass, and dev-token fallback.
2. **`tests/test_smoke.py`** (1 test): High-speed smoke test validating package imports, versioning, core data models, and pipeline runner instantiation.
3. **`tests/test_priority_and_next_check.py`** (7 tests): Validates strongly-typed `Priority` enum ordering (`<`, `<=`, `>`, `>=`), rank sorting, JSON serialization, and `NextCheckSuggester` technique and service mappings.
4. **`tests/test_attack_path_api.py`** (3 tests): Validates FastAPI attack-path generation, choke-point calculation, AI narrative attachment, and 404 validation.
5. **`tests/test_benchmark.py`** (3 tests): Tests Ollama model discovery, metric calculations, and comparative reporting.
6. **`tests/test_correlation_api.py`** (2 tests): Tests FastAPI correlation clustering and advisory narrative endpoints.
7. **`tests/test_grounding.py`** (6 tests): Validates that the AI cannot invent CVEs, open ports, or IPs, and confirms resistance against adversarial prompt injections.
8. **`tests/test_hallucination_suite.py`** (3 tests): Tests the evaluation engine against known hallucination and prompt injection datasets.
9. **`tests/test_json_repair.py`** (6 tests): Tests the multi-stage JSON repair engine against truncated outputs, missing commas, unescaped quotes, and markdown fences.
10. **`tests/test_next_check_api.py`** (5 tests): Tests FastAPI next-check rule catalog, single-finding tailored playbooks, 404 validation, and safe-only batch generation.
11. **`tests/test_nl_query_api.py`** (4 tests): Tests FastAPI natural language compilation, structured AST execution, and query fields catalog.
12. **`tests/test_pipeline.py`** (4 tests): Tests end-to-end batch processing, model validation, report export generation, and API session lifecycle.
13. **`tests/test_schema_validation.py`** (5 tests): Validates Pydantic v2 schemas and normalizers against malformed scanner inputs.
14. **`ai_advisory/tests/test_advisory.py`** (4 tests): Tests live/offline EPSS lookup, CISA KEV lookup, CVSS trap handling, and threat intel aggregation.
15. **`ai_advisory/tests/test_attack_path.py`** (6 tests): Tests MITRE ATT&CK mapping, zone classification, multi-hop kill-chain discovery, deterministic choke-point selection, and sync/async pipeline execution.
16. **`ai_advisory/tests/test_correlation.py`** (7 tests): Tests finding similarity calculations, component matching, connected-component clustering, deterministic frequency tie-breakers, and bounded concurrency with semaphores.
17. **`ai_advisory/tests/test_next_check.py`** (9 tests): Tests baseline security rule matching across all categories/ports, safety tier tagging (`SAFE_READ_ONLY`, `LOW_IMPACT_PROBE`, `POTENTIALLY_INTRUSIVE`), authorization flags, and command template tailoring.
18. **`ai_advisory/tests/test_nl_query.py`** (9 tests): Tests heuristic regex compilation, threat intel filtering, operator evaluation (`EQ`, `NEQ`, `GT`, `CONTAINS`, `IN`, `BETWEEN`), logical combination, and sorting.

---

## 9. Repository Structure

```
c:\AI_Advisory\
├── README.md                          # Master project documentation & system blueprint
├── pyproject.toml                     # Pytest runner configuration & project metadata
├── cli.py                             # Unified platform CLI tool (analyze, correlate, attack-paths, query, next-checks)
├── models.py                          # Unified finding models, analyses, next-check plans, and report structures
├── requirements.txt                   # Pinned production and test dependencies
├── docs/
│   ├── PROJECT_PHASE_PLAN.md          # Multi-milestone roadmap & implementation tracker
│   ├── KNOWN_ISSUES_AND_VULNERABILITIES.md # Comprehensive vulnerability & technical debt audit
│   ├── MILESTONE_1_IMPLEMENTATION_PLAN.md # Milestone 1 architectural specification
│   ├── MILESTONE_2_IMPLEMENTATION_PLAN.md # Milestone 2 architectural specification
│   ├── MILESTONE_3_IMPLEMENTATION_PLAN.md # Milestone 3 architectural specification
│   └── MILESTONE_4_IMPLEMENTATION_PLAN.md # Milestone 4 architectural specification
│
├── api/
│   ├── auth.py                        # Token-based authentication, constant-time compare & header verification
│   └── server.py                      # FastAPI application, authenticated router & REST endpoints
├── pipeline/
│   ├── ai_engine.py                   # Multi-provider LLM adapter & dynamic heuristics
│   ├── runner.py                      # FindingsPipelineRunner, next-check suggester wiring & export compiler
│   ├── prompts.py                     # System cyber prompts & isolated payloads
│   └── json_repair.py                 # Multi-stage self-healing JSON parser
├── grounding/
│   ├── evaluator.py                   # 13-rule deterministic grounding evaluator
│   ├── guardian.py                    # IBM Granite Guardian 3 (8B) safety filter
│   └── rules.py                       # Formal cybersecurity grounding rule definitions
├── schema/                            # Context payloads, normalizers, and JSON schemas
├── static/
│   ├── index.html                     # Unslopped Graphite operations console UI
│   ├── styles.css                     # 4px grid, neutral ramp, safety badges, AST pills instrument styling
│   └── app.js                         # Client controller, authenticated fetch interceptor, inspector, query runner
├── data/
│   └── findings.json                  # 15 benchmark enterprise security findings
├── tests/                             # Integration tests for API, auth, grounding, pipelines & benchmarks
│   ├── __init__.py                    # Package marker for automated test discovery
│   ├── test_smoke.py                  # CI smoke test verifying imports and core structures
│   ├── test_auth.py                   # Token authentication & health probe tests
│   ├── test_priority_and_next_check.py# Priority enum ordering & NextCheckSuggester tests
│   └── ...                            # Subsystem API, schema & grounding test suites
│
└── ai_advisory/                       # Core AI Advisory & Intelligence Package
    ├── models.py                      # Strongly-typed Priority enum, threat intel, SSVC, cluster, attack-path models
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
    │   ├── suggester.py               # MITRE ATT&CK technique & service follow-up check suggester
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

## 10. Roadmap: Project Milestones & Upcoming Improvements

### 10.1 Completed Milestones & Architectural Upgrades
* **Phase 0 & 1 (Complete)**: Deterministic Grounding & Anti-Hallucination Defense (13-rule claim evaluator, IBM Granite Guardian 3 dual-engine safety, self-healing JSON parser).
* **Phase 2 (Complete)**: Real-World Threat Intelligence & Mathematical SSVC Prioritization (FIRST.org EPSS client, CISA KEV catalog client, weighted composite risk formula, CISA SSVC decision bands).
* **Milestone 1 (Complete)**: Finding Correlation & Deduplication Engine (Pairwise composite scoring, graph clustering, root-cause taxonomy classifier, unified remediation strategy narrative, UI modal, CLI).
* **Milestone 2 (Complete)**: Attack-Path Chaining & Lateral Movement Analysis (MITRE ATT&CK technique mapping, defense zone hierarchy, multi-hop kill chain formulation, deterministic choke-point mitigation identification, web console timeline modal, CLI).
* **Milestone 3 (Complete)**: Natural Language Query Engine over Findings (NL-to-Filter AST compilation, deterministic in-memory executor with zero hallucinations, web console prompt bar with active AST pills, REST API endpoints, CLI subcommand).
* **Milestone 4 (Complete)**: "Next-Check" Advisory Scanner Suggester (Deterministic baseline verification rule catalog, safety classification tiers `SAFE_READ_ONLY`/`LOW_IMPACT_PROBE`/`POTENTIALLY_INTRUSIVE`, evidence-tailored command templates, web console verification playbook modal, REST API, CLI subcommand).
* **Core Hardening & Quality Sprint (Complete)**:
  - Token-Based API Authentication (`api/auth.py`, Bearer/X-API-Key, constant-time compare, public `/health` probe, UI fetch interceptor).
  - Pinned exact dependency versions in `requirements.txt`.
  - Comprehensive type annotations and docstring coverage across normalizers, runners, and models.
  - Automated CI test execution setup via `pyproject.toml` and CI smoke tests.
  - MITRE ATT&CK Next-Check Suggester (`ai_advisory/next_check/suggester.py`) integrated into pipeline runner.
  - Strongly-typed `Priority` Enum (`P0`, `P1`, `P2`, `P3`) with rank-based comparative operators.
  - Comprehensive vulnerability & technical debt audit documented in `docs/KNOWN_ISSUES_AND_VULNERABILITIES.md`.

---

### 10.2 Upcoming Milestones (In Progress & Next)

#### 🎯 Milestone 5: Human-in-the-Loop Sign-off & Enterprise Dispatch
* **Review State Machine**: Implement formal triage review lifecycle (`DRAFT` &rarr; `UNDER_REVIEW` &rarr; `APPROVED` / `REJECTED`) with analyst audit logging and reason codes.
* **Automated GitHub PR Patch Branch Dispatcher**:
  - Automatically checkout a dedicated remediation branch (e.g., `remediation/cve-2023-44487-fix`).
  - Stage the syntax-checked code diff generated in `code_sample_patch`.
  - Open a formal GitHub/GitLab Pull Request with a structured template containing the CISO Executive Summary, Developer Technical Rationale, and Next-Check verification steps.
* **Multi-Target Dispatch Adapters**:
  - **Jira Cloud / Data Center**: Auto-create and synchronize backlog tickets with SSVC priority mappings.
  - **ServiceNow**: Push high-priority incidents directly to Security Operations (SecOps) tables.
  - **Slack / Teams**: Post interactive incident cards with quick "Approve / Dispatch PR" action buttons.

#### 🧠 Milestone 6: Supervised False-Positive Classifier & Posture Drift Analytics
* **Classical ML Classifier (`scikit-learn` / `XGBoost`)**:
  - Train an explainable supervised classifier on historical analyst overrides and dismissal telemetry.
  - Compute a deterministic `false_positive_probability` score alongside AI triage.
* **Release-Over-Release Posture Drift Analytics**:
  - Track security posture across scanning cycles (new findings introduced, resolved findings, aging vulnerabilities).
  - Compute Mean-Time-To-Remediate (MTTR) by asset criticality and team owner.
  - Quantify noise suppression and analyst hours saved via root-cause correlation.

---

### 10.3 Future Architecture & Hardening Improvements

#### 🗄️ Enterprise Storage & Multi-Tenancy
* **Database Persistence Layer**: Migrate active finding and report state from in-memory runtime dictionaries (`state["findings"]`) to an asynchronous database backend (PostgreSQL with SQLAlchemy or Tortoise ORM / SQLite for local development).
* **Multi-Tenancy & RBAC**: Tenant workspace isolation, role-based access control (Admin, Security Analyst, Developer Read-Only), and granular API key scoping.

#### 🔍 RAG Vector Index & Real-Time Threat Streams
* **Historical Finding Knowledge Base**: Vector embedding index (pgvector / ChromaDB) over historical remediation playbooks, internal engineering conventions, and approved patch diffs to boost LLM patch generation accuracy.
* **Real-Time NVD & GitHub Advisory Ingestion**: Automated background polling and webhook ingestion for live CVE announcements, CVSS v4 updates, and vendor security advisories.

#### 🛡️ Security Hardening Sprint (Addressing Known Issues)
As cataloged in [KNOWN_ISSUES_AND_VULNERABILITIES.md](file:///c:/AI_Advisory/docs/KNOWN_ISSUES_AND_VULNERABILITIES.md), the post-project hardening sprint will resolve:
* **Runtime Crash Resilience**: Guarding against malformed endpoints without schemes (`extract_port_from_endpoint`), division-by-zero protection on empty cluster sets, and date parsing fallbacks.
* **Security & Sanitization**: Restricting wildcard CORS (`allow_origins=["*"]`) to configured origins, implementing strict Content-Security-Policy (CSP) headers, and adding DOMPurify sanitization for raw scanner payload rendering in the console.
* **Query AST Hardening**: Expanding regex compilation for complex nested query clauses (`AND`/`OR` compound logic).
