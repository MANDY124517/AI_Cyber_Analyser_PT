# 🗺️ Milestone 4 Implementation Plan: "Next-Check" Advisory Scanner Suggester

> **Status**: Ready for Execution  
> **Milestone**: 4 (Phase 6 of the AI Advisory Roadmap)  
> **Target Package**: `ai_advisory/next_check/`, `api/server.py`, `cli.py`, `static/`  
> **Guiding Principle**: *Deterministic baseline rules define valid security verification checks; the AI advisory layer tailors them to finding evidence, parameters, and telemetry. All checks are strictly advisory recommendations for human pentesters or scan schedulers — zero autonomous or destructive exploitation.*

---

## 1. Executive Summary & Objective

When security scanners detect an initial vulnerability or exposed service (e.g. an unauthenticated Redis instance, an SSRF on an image upload endpoint, or a critical Log4j finding), security analysts and penetration testers immediately face the question:
> *"What deeper verification checks, adjacent reconnaissance, or lateral probes must be run next to confirm the true blast radius without disrupting production?"*

Milestone 4 implements the **"Next-Check" Advisory Scanner Suggester**:
- A hybrid engine combining a **deterministic baseline rule catalog** (derived from OWASP WSTG, CIS Benchmarks, and NIST SP 800-115) with an **evidence-grounded AI advisor**.
- It analyzes confirmed findings, asset metadata, open ports, and scanner payloads to formulate a prioritized, context-specific **Verification Playbook**.
- It enforces a strict **Safety Boundary**: Every check is explicitly tagged with a `SafetyRating` (`SAFE_READ_ONLY`, `LOW_IMPACT_PROBE`, `POTENTIALLY_INTRUSIVE`) and indicates whether human authorization or a maintenance window is required before running.

---

## 2. The Cardinal Safety Boundary & Deterministic Split

To protect enterprise production environments and eliminate unintended denial-of-service or compliance violations, Milestone 4 enforces an absolute architectural separation:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. DETERMINISTIC VERIFICATION RULE ENGINE                                   │
│ • Curated matrix of standard security verification checks (OWASP / CIS)     │
│ • Deterministic matching by Category, CWE, CVE, open ports, and components  │
│ • Absolute authority on safety ratings & authorization requirements         │
│ • 100% offline reproducible verification catalog                            │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ (Matched Baseline Rules)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 2. SCHEMA-CONSTRAINED AI ADVISORY TAILOR                                    │
│ • Ingests specific finding telemetry (endpoints, parameters, error banners) │
│ • Customizes generic command templates with target URLs & parameter names   │
│ • Generates contextual risk rationale: "Why this check matters right now"   │
│ • Fallback: 100% deterministic template population if LLM is offline        │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ (Advisory Next-Check Playbook)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 3. HUMAN PENTESTER / AUTOMATED SCAN SCHEDULER                               │
│ • Read-Only Checks: Can be automatically scheduled or safely run instantly  │
│ • Invasive Probes: Require explicit human approval & pentest change window   │
│ • ZERO autonomous offensive exploitation by the AI                          │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Safety Classification Tiers:
1. `SAFE_READ_ONLY` (Green): Passive configuration audit, HTTP header inspection, DNS query, or TLS handshake. No payload injected; zero production risk.
2. `LOW_IMPACT_PROBE` (Yellow): Single benign test probe, version banner query, or read-only API query (e.g., `sts:GetCallerIdentity`). Extremely low risk.
3. `POTENTIALLY_INTRUSIVE` (Red): Active capability test, memory dump inspection, credential spray test, or egress callback verification. **Explicit human sign-off required**.

---

## 3. Core Verification Scenarios & Rule Matrix

The engine supports 10 primary enterprise verification patterns:

| Trigger Finding / Vulnerability | Primary Check Type | Recommended Next Verification Check | Safety Rating | Auth Required |
|---|---|---|---|---|
| **Unauthenticated Redis / Memcached** (`6379/tcp`) | Configuration Audit | Test unauthenticated memory inspection (`INFO`, `CONFIG GET`); verify if SSH key directory write is prevented | `LOW_IMPACT_PROBE` | Yes |
| **SQL Injection** (`CWE-89`) | Deep Exploit Verification | Verify DB execution privilege level (`CURRENT_USER`); test for second-order injection in backend reports | `POTENTIALLY_INTRUSIVE` | Yes |
| **Server-Side Request Forgery** (`CWE-918`) | Safe Active Probe | Test cloud IMDS access (`169.254.169.254` token enforcement); probe localhost port loopbacks (`127.0.0.1:8080`) | `LOW_IMPACT_PROBE` | Yes |
| **Remote Code Execution / Log4j** (`CVE-2021-44228`) | Network Isolation Audit | Test outbound egress firewall filtering (DNS/LDAP/RMI on 53, 389, 1099); audit host IAM instance profile | `SAFE_READ_ONLY` | No |
| **Leaked AWS/Cloud Credentials** (`Secret Leak`) | IAM Scope Audit | Execute `sts:GetCallerIdentity` (safe caller test); audit CloudTrail logs for unauthorized usage | `SAFE_READ_ONLY` | No |
| **IDOR / Broken Object Authorization** (`CWE-639`) | Authorization Test | Verify cross-tenant access boundary; test sequential vs non-guessable UUID enumeration | `LOW_IMPACT_PROBE` | Yes |
| **Weak SSL/TLS Ciphers / Deprecated SSH** | Protocol Audit | Run non-intrusive cipher enumeration (`nmap --script ssl-enum-ciphers`); verify forward secrecy (ECDHE) | `SAFE_READ_ONLY` | No |
| **Exposed Kubernetes API / etcd** (`6443/tcp`, `2379/tcp`) | API Auth Audit | Probe unauthenticated `/version` and `/healthz`; audit RBAC anonymous access settings | `SAFE_READ_ONLY` | No |
| **Cross-Site Scripting (Stored XSS)** (`CWE-79`) | Impact Audit | Inspect session cookie flags (`HttpOnly`, `SameSite`, `Secure`); verify Content Security Policy (`CSP`) headers | `SAFE_READ_ONLY` | No |
| **Directory / Path Traversal** (`CWE-22`) | Boundary Test | Test non-sensitive path boundary (`/etc/issue` or `win.ini`); test container rootfs escape isolation | `POTENTIALLY_INTRUSIVE` | Yes |

---

## 4. Technical Deliverables & Architecture

```
c:\AI_Advisory\
├── ai_advisory/
│   ├── models.py                      # Extended with Next-Check Pydantic v2 domain models
│   ├── next_check/                    # [NEW MODULE] Milestone 4 Core Engine
│   │   ├── __init__.py
│   │   ├── models.py                  # NextCheckSuggestion, FindingNextCheckPlan, BatchNextCheckReport
│   │   ├── rule_engine.py             # Deterministic baseline rule matrix & matcher
│   │   ├── prompts.py                 # Isolated LLM prompts for context tailoring
│   │   ├── advisor.py                 # AI next-check advisor with offline deterministic fallback
│   │   └── pipeline.py                # End-to-end NextCheckPipeline orchestrator
│   └── tests/
│       └── test_next_check.py         # Pytest suite for rule matching, safety checks & advisor
│
├── models.py                          # Unified platform models synchronized
├── api/
│   └── server.py                      # REST endpoints (/api/next-checks/...)
├── cli.py                             # CLI subcommand: python cli.py next-checks
├── static/
│   ├── index.html                     # UI modal & tab for Next-Check Playbooks
│   ├── styles.css                     # Safety badges, copyable command blocks, and playbooks
│   └── app.js                         # Next-check API integration & interactive drawer
└── tests/
    └── test_next_check_api.py         # FastAPI integration tests for next-check endpoints
```

---

## 5. Domain Models (`ai_advisory/next_check/models.py`)

```python
class NextCheckType(str, Enum):
    PASSIVE_INSPECTION = "PASSIVE_INSPECTION"
    CONFIGURATION_AUDIT = "CONFIGURATION_AUDIT"
    SAFE_ACTIVE_PROBE = "SAFE_ACTIVE_PROBE"
    DEEP_EXPLOIT_VERIFICATION = "DEEP_EXPLOIT_VERIFICATION"
    EGRESS_ISOLATION_TEST = "EGRESS_ISOLATION_TEST"
    IAM_PRIVILEGE_AUDIT = "IAM_PRIVILEGE_AUDIT"

class SafetyRating(str, Enum):
    SAFE_READ_ONLY = "SAFE_READ_ONLY"             # 0 risk (passive headers, configs)
    LOW_IMPACT_PROBE = "LOW_IMPACT_PROBE"         # Low risk (single benign query)
    POTENTIALLY_INTRUSIVE = "POTENTIALLY_INTRUSIVE" # Medium/High risk (requires pentest authorization)

class NextCheckSuggestion(BaseModel):
    check_id: str = Field(..., description="Unique check identifier, e.g. NC-REDIS-01")
    title: str = Field(..., description="Short descriptive title of the check")
    test_type: NextCheckType
    safety_rating: SafetyRating
    authorization_required: bool = Field(..., description="Whether explicit human sign-off is mandatory")
    prerequisite_finding_id: str = Field(..., description="Triggering finding ID (e.g. SEC-001)")
    target_asset: str
    target_endpoint: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    rationale: str = Field(..., description="Why this verification check is recommended")
    recommended_tool: str = Field(..., description="Tool or utility (e.g. curl, nmap, aws-cli, openssl)")
    command_template: str = Field(..., description="Safe, non-destructive CLI command template")
    expected_positive_indicator: str = Field(..., description="Telemetry signal confirming presence of vulnerability")
    expected_negative_indicator: str = Field(..., description="Telemetry signal confirming existing controls block attack")

class FindingNextCheckPlan(BaseModel):
    finding_id: str
    finding_title: str
    finding_severity: str
    asset: str
    total_checks: int
    safe_checks_count: int
    intrusive_checks_count: int
    executive_rationale: str
    suggestions: List[NextCheckSuggestion]

class BatchNextCheckReport(BaseModel):
    total_findings_evaluated: int
    total_checks_generated: int
    safe_read_only_count: int
    low_impact_count: int
    intrusive_count: int
    plans: List[FindingNextCheckPlan]
    generated_at: str
```

---

## 6. Implementation Steps & Verification Gates

### Step 1: Domain Models Definition
- Extend `ai_advisory/models.py` and synchronize to root `models.py`.
- Define `NextCheckType`, `SafetyRating`, `NextCheckSuggestion`, `FindingNextCheckPlan`, and `BatchNextCheckReport`.

### Step 2: Deterministic Verification Rule Engine (`rule_engine.py`)
- Implement `NextCheckRuleEngine` with pre-defined security rules covering the OWASP Top 10, CWE classifications, open ports, and known CVE types.
- Ensure deterministic rule matching keyed by:
  - Vulnerability Category (`CVE`, `XSS`, `SQL Injection`, `SSRF`, `IDOR/BOLA`, `Secret Leak`, `Exposed Services`, `SSL/TLS Issues`).
  - Open Ports (`6379`, `22`, `443`, `8080`, `2379`, `6443`).
  - CWE and CVE IDs.
- Tag each rule with authoritative `safety_rating` and `authorization_required` flags.

### Step 3: Schema-Constrained Advisory Tailor (`prompts.py` & `advisor.py`)
- Create isolated system and user prompt templates in `prompts.py` (enforcing JSON schema and isolating finding context).
- Implement `NextCheckAdvisor`:
  - `generate_plan(finding, matched_rules)`: Tailors generic rules into target-specific command templates (replacing placeholders with real endpoints and params).
  - High-fidelity offline heuristic fallback for offline/air-gapped execution (0ms, 100% reliable).

### Step 4: Pipeline Orchestrator (`pipeline.py`)
- Implement `NextCheckPipeline` coordinating rule matching, AI tailoring, and batch report compilation.
- Expose `generate_plan_for_finding(finding)` and `generate_batch_report(findings)`.

### Step 5: REST API Integration (`api/server.py`)
- `GET /api/next-checks/rules`: Catalog of supported verification check rules.
- `POST /api/next-checks/plan/{finding_id}`: Generate targeted next-check plan for a single finding.
- `POST /api/next-checks/batch`: Generate global verification playbook across all active queue findings.

### Step 6: Unified CLI Subcommand (`cli.py`)
- Add `next-checks` subcommand to `cli.py`:
  - `python cli.py next-checks --id SEC-001`: Render Rich table/panel of suggestions for a single finding.
  - `python cli.py next-checks --all`: Global prioritized playbook.
  - `python cli.py next-checks --safe-only`: Filter to only `SAFE_READ_ONLY` checks.
  - `python cli.py next-checks --export next_checks.json`: Export to JSON.

### Step 7: Web Console Integration (`static/`)
- In finding inspector detail view: Add a **"Recommended Next-Checks"** section.
- Safety badges: `SAFE (READ-ONLY)` (green pill), `LOW IMPACT` (amber pill), `AUTH REQUIRED` (purple pill).
- Copyable terminal code blocks for CLI commands.
- Header button **"Verification Playbook"** opening a global modal with filters by safety level.

### Step 8: Automated Pytest Suites & Verification
- `ai_advisory/tests/test_next_check.py`:
  - Test deterministic rule matching across all categories and ports.
  - Test safety rating enforcement and authorization requirements.
  - Test offline heuristic template population.
- `tests/test_next_check_api.py`:
  - Test `/api/next-checks/plan/{id}` and `/api/next-checks/batch`.
  - Verify 404 handling for invalid finding IDs.
- Run complete test suite: confirm all 60 existing tests + new tests pass at 100%.

### Step 9: Documentation & Master Plan Sync
- Update `README.md` with CLI commands and API endpoints.
- Update `docs/PROJECT_PHASE_PLAN.md` tracking Milestone 4 progress.
- Commit all changes cleanly to Git.

