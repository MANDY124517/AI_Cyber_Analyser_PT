# 🛠️ Milestone 1 Implementation Plan: Classical Finding Correlation & Deduplication Engine

> **Document Status**: Ready for Execution  
> **Milestone**: 1 (Phase 3 of the AI Advisory Roadmap)  
> **Target Package**: `ai_advisory/correlation/` & `Security/api/`, `Security/static/`

---

## 1. Problem Statement & Motivation

Enterprise security scanners (SAST, DAST, SCA, Cloud posture) flood engineering teams with redundant alerts. When a single base container image or shared library is vulnerable, or when a common server configuration is deployed fleet-wide:
- A single vulnerable component (e.g., `log4j-core:2.14.1`) can spawn **50+ identical alerts** across microservice instances.
- Multiple different CVEs (e.g., 5 Spring Framework flaws) might hit the **exact same code component**.
- Pervasive infrastructure patterns (e.g., weak TLS ciphers) appear across dozens of public subdomains.

This creates **alert fatigue**, masks critical unique vulnerabilities, and wastes sprint cycles creating 50 separate Jira tickets when **one unified base-image upgrade or configuration patch resolves all of them**.

---

## 2. Architectural Design & Separation of Concerns

Adhering strictly to [`AI_Advisory_Layer.md`](file:///c:/AI_Advisory/AI_Advisory_Layer.md) (Sections 2, 5, 6, and 9):
- **Grouping logic must be 100% deterministic and classical**: AI must **never** decide cluster membership or invent grouping boundaries. Classical similarity metrics (TF-IDF, Jaccard, component matching, and network/asset proximity) execute deterministically to ensure auditability and reproducibility.
- **AI generates the advisory synthesis**: The LLM consumes the pre-grouped cluster and drafts a **Root-Cause Group Narrative** (identifying the underlying shared flaw, calculating deduplicated blast radius, and formulating a unified remediation strategy).

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. INPUT: Enriched Security Findings Dataset (N Findings)                   │
│ (Each finding has CVE, CWE, Asset, Component, Endpoint, Evidence, Risk)     │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 2. DETERMINISTIC SIMILARITY MATRIX & CLUSTERING ENGINE                      │
│ Compute pairwise composite similarity:                                       │
│   S(f1, f2) = w_cve*Match(CVE) + w_comp*Sim(Component) +                  │
│               w_cwe*Sim(CWE) + w_asset*Sim(Asset/VPC)                       │
│ Threshold clustering (θ ≥ 0.65) → Deterministic Cluster IDs (CORR-001, etc.)│
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 3. CLUSTER ROOT-CAUSE TAXONOMY CLASSIFICATION                               │
│ Categorizes each cluster deterministically:                                 │
│ • SHARED_VULNERABLE_PACKAGE (Same library across multiple hosts)            │
│ • SHARED_INFRASTRUCTURE_MISCONFIGURATION (Fleet-wide SSL/WAF/CORS pattern)   │
│ • SHARED_CODEBASE_FLAW (Same endpoint logic in multiple environments)       │
│ • COMMON_EXPOSED_SERVICE (Same daemon exposed across cluster IPs)           │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 4. GROUNDED AI ROOT-CAUSE NARRATIVE GENERATOR                               │
│ • Root-Cause Summary for Leadership (Why these are one problem)             │
│ • Shared Technical Mechanism & Blast Radius                                 │
│ • Unified Remediation Strategy (Patch once at root, fix 50 instances)       │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 5. PRESENTATION & INTEGRATION                                               │
│ • REST API: POST /api/correlation/cluster                                   │
│ • SOC Console UI: "🔗 Root-Cause Clusters" tab with noise reduction metric   │
│ • Rich CLI: python cli.py correlate                                         │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Detailed Technical Components

### 3.1 Data Models (`ai_advisory/models.py` & `Security/models.py`)

```python
class RootCauseType(str, Enum):
    SHARED_VULNERABLE_PACKAGE = "SHARED_VULNERABLE_PACKAGE"
    SHARED_INFRASTRUCTURE_MISCONFIG = "SHARED_INFRASTRUCTURE_MISCONFIG"
    SHARED_CODEBASE_FLAW = "SHARED_CODEBASE_FLAW"
    COMMON_EXPOSED_SERVICE = "COMMON_EXPOSED_SERVICE"
    SYSTEMIC_VULNERABILITY_PATTERN = "SYSTEMIC_VULNERABILITY_PATTERN"

class CorrelationNarrative(BaseModel):
    """Schema-constrained AI narrative for a cluster."""
    root_cause_summary: str = Field(..., description="Plain-language explanation of the shared defect")
    shared_mechanism: str = Field(..., description="Underlying library, image, or configuration driving the flaw")
    blast_radius_summary: str = Field(..., description="Deduplicated impact across assets and environments")
    unified_remediation_strategy: str = Field(..., description="Singular fix strategy addressing all instances")
    priority_guidance: str = Field(..., description="Recommended handling urgency for engineering leadership")

class CorrelationCluster(BaseModel):
    """Deterministic cluster of correlated findings."""
    cluster_id: str = Field(..., description="Unique cluster ID (e.g., CORR-001)")
    title: str = Field(..., description="Representative cluster title")
    root_cause_type: RootCauseType
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    affected_component: Optional[str] = None
    finding_ids: List[str] = Field(..., description="IDs of constituent findings")
    total_findings: int
    affected_assets: List[str] = Field(..., description="Deduplicated affected assets")
    max_severity: str
    max_composite_risk: float
    highest_ssvc_decision: str
    narrative: Optional[CorrelationNarrative] = None

class CorrelationReport(BaseModel):
    """Aggregate correlation results."""
    total_raw_findings: int
    total_clusters: int
    noise_reduction_percentage: float = Field(..., description="100 * (1 - clusters/raw)")
    clusters: List[CorrelationCluster]
    generated_at: str
```

---

### 3.2 Pairwise Similarity Scoring (`ai_advisory/correlation/similarity.py`)

The composite similarity $S(f_A, f_B) \in [0.0, 1.0]$ between finding $A$ and finding $B$ is calculated using weighted feature matching:

1. **Exact CVE Match ($w = 0.40$)**:
   - If $CVE_A == CVE_B$ (both non-null): $score = 1.0$.
2. **Component & Package Similarity ($w = 0.30$)**:
   - Token-based normalized Levenshtein / Jaccard similarity between `component` strings (e.g. `log4j-core:2.14.1` and `log4j-core:2.14.0` $\rightarrow 0.90$).
3. **Vulnerability Category / CWE Match ($w = 0.15$)**:
   - Exact category/CWE match: $score = 1.0$.
4. **Asset & Endpoint Proximity ($w = 0.15$)**:
   - Same asset, domain, or subnet: $score = 1.0$. Shared environment tag: $score = 0.5$.

A pair is connected if $S(f_A, f_B) \ge 0.65$, or if they share an identical non-null CVE identifier.

---

### 3.3 Deterministic Clustering Engine (`ai_advisory/correlation/clusterer.py`)

1. Build an adjacency graph of findings where edges represent similarity $\ge 0.65$.
2. Compute **Connected Components** or **Single-Linkage Hierarchical Clusters**.
3. For each cluster:
   - Identify the primary CVE (if any).
   - Determine the representative component name.
   - Assign the highest severity and maximum composite risk score among member findings.
   - Classify the `root_cause_type` deterministically:
     - If $>1$ asset shares the same package $\rightarrow$ `SHARED_VULNERABLE_PACKAGE`.
     - If category is SSL/TLS, CORS, or Cloud Storage $\rightarrow$ `SHARED_INFRASTRUCTURE_MISCONFIG`.
     - If the same endpoint path occurs across subdomains $\rightarrow$ `SHARED_CODEBASE_FLAW`.
     - If service port (e.g. 6379, 27017, 9200) repeats across IPs $\rightarrow$ `COMMON_EXPOSED_SERVICE`.
4. Deterministically sort clusters by `max_composite_risk` descending and assign stable IDs: `CORR-001`, `CORR-002`, ...

---

### 3.4 Grounded AI Root-Cause Narrator (`ai_advisory/correlation/narrative.py`)

- **Prompt Design**: Feeds the LLM the list of constituent findings, common assets, and evidence snippets inside prompt isolation boundaries.
- **Constraints**:
  - Forbids inventing findings outside the cluster.
  - Requires output matching the `CorrelationNarrative` JSON schema.
- **Offline Fallback**: High-fidelity deterministic heuristic engine that generates expert root-cause narratives even when offline or without LLM API keys.

---

### 3.5 API Endpoints (`Security/api/server.py`)

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/correlation/cluster` | Runs deterministic clustering on active findings (fast, no LLM call). |
| `POST` | `/api/correlation/cluster-with-narrative` | Runs clustering + generates AI root-cause narratives. |
| `GET` | `/api/correlation/clusters` | Retrieves current active clusters from state. |
| `GET` | `/api/correlation/clusters/{cluster_id}` | Retrieves a single cluster with full finding records. |

---

### 3.6 Cyber SOC Dashboard UI (`Security/static/`)

1. **New Navigation Tab**: Add **"🔗 Root-Cause Clusters"** alongside Executive and Developer views.
2. **Noise Reduction Metric Banner**:
   - "📊 **Noise Reduction**: 15 Scanner Findings $\rightarrow$ 4 Root Causes (**73% Noise Reduction**)".
3. **Cluster Card Design**:
   - Header with cluster title, root-cause type badge, and maximum severity badge.
   - Deduplicated assets chip list (e.g., `[auth.corp.internal, billing.corp.internal, api.corp.internal]`).
   - "💡 **Unified Remediation Strategy**" highlighted container showing how fixing the root resolves all member findings.
   - Accordion view to expand and inspect the individual underlying findings.

---

## 4. Test Suite & Verification Plan (`ai_advisory/tests/test_correlation.py`)

1. **`test_same_cve_different_assets_clusters`**:
   - Asserts that 3 findings with `CVE-2021-44228` across 3 distinct host assets cluster into a single `SHARED_VULNERABLE_PACKAGE` group.
2. **`test_dissimilar_findings_separate`**:
   - Asserts that an SQL injection on `catalog.store.internal` and a weak TLS cipher on `checkout.store.internal` never cluster together.
3. **`test_noise_reduction_metric`**:
   - Asserts that passing 15 benchmark findings produces $\le 7$ clusters, achieving $>50\%$ noise reduction.
4. **`test_cluster_determinism`**:
   - Runs clustering 50 times on shuffled inputs and asserts identical cluster IDs, members, and root causes.
5. **`test_narrative_schema_and_offline_fallback`**:
   - Verifies that both live LLM and offline fallback produce 100% valid `CorrelationNarrative` models.

