# 🗺️ Milestone 5 Implementation Plan: Human-in-the-Loop Sign-off & Enterprise Dispatch

> **Status**: Approved for Implementation  
> **Milestone**: 5 (Phase 7 of the AI Advisory Layer Roadmap)  
> **Target Package**: `ai_advisory/dispatch/`, `api/server.py`, `cli.py`, `static/`  
> **Guiding Principle**: *No autonomous or unreviewed ticket creation. AI analyzes, correlates, and drafts remediations; certified human security analysts review, adjust, and authorize dispatch. Every action is cryptographically recorded in an immutable, tamper-evident audit log before reaching Jira, GitHub, or ServiceNow.*

---

## 1. Executive Summary & Objective

In enterprise security operations, automated scanners and AI reasoning engines cannot be given unsupervised write access to production ticket systems (Jira, ServiceNow) or code repositories (GitHub PRs). Unverified AI suggestions risk alert flooding, incorrect patch applications, hallucinated dependencies, and developer fatigue.

**Milestone 5 implements the Human-in-the-Loop (HITL) Sign-off State Machine & Enterprise Dispatcher**:
1. **Analyst Review State Machine**: Governs finding and cluster lifecycles across five deterministic states (`DRAFT` → `PENDING_REVIEW` → `APPROVED` / `REJECTED` → `DISPATCHED`).
2. **Analyst Edit Tracking & Provenance**: Computes edit-distance and token similarity between AI-generated remediation drafts and the final human-edited versions, tracking model drift and human intervention rates.
3. **Enterprise Integration Connectors**:
   - **Atlassian Jira Software**: REST API v3 connector mapping SSVC priorities to Jira priority schemes and generating structured Markdown/ADF issues.
   - **GitHub**: Issues and Pull Request (PR) generator creating security remediation branches with patch diffs.
   - **ServiceNow SecOps**: Table API connector populating `sn_si_incident` security incidents.
   - **Offline / Mock Dispatcher**: Zero-network file bundle emitter for air-gapped or testing environments.
4. **Tamper-Evident Audit Trail**: Append-only SHA-256 chained audit ledger recording every state transition, approving analyst identity, review comments, and external ticket IDs.

---

## 2. Architectural Separation & Cardinal Safety Boundaries

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. AI ADVISORY LAYER (Milestones 1 - 4)                                     │
│ • Finding Correlation Clusters (CLU-*)                                      │
│ • Attack Paths & MITRE ATT&CK Kill Chains (PATH-*)                          │
│ • Natural Language Query Filters & Next-Check Playbooks                     │
│ • Output Status: DRAFT (Non-authoritative proposal)                        │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 2. HUMAN-IN-THE-LOOP (HITL) REVIEW STATE MACHINE                            │
│ • Transitions: DRAFT ──► PENDING_REVIEW ──► APPROVED / REJECTED             │
│ • Review Interface: Side-by-side diff of AI draft vs Analyst Edits          │
│ • Edit Metric: Levenshtein distance & token overlap computed                │
│ • Rejection Feedback: Captured for Milestone 6 Supervised FP Classifier     │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ (Explicit Approval + Signature)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 3. ENTERPRISE DISPATCH ENGINE & CRYPTOGRAPHIC AUDIT LOG                     │
│ • Immutable SHA-256 chained audit log (JSONL)                               │
│ • Modular Connectors: Jira REST API, GitHub PR/Issue, ServiceNow SecOps     │
│ • Strict Pre-condition: Refuses dispatch if item status != APPROVED         │
│ • Output Status: DISPATCHED (Tagged with external ticket key: JIRA-1042)    │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Review State Transition Matrix:

| Current State | Target State | Trigger / Actor | Validation Constraint |
| :--- | :--- | :--- | :--- |
| `DRAFT` | `PENDING_REVIEW` | Pipeline / System | Telemetry grounding validated; draft generated. |
| `PENDING_REVIEW` | `APPROVED` | Security Analyst | Analyst identity provided; optional text edits captured. |
| `PENDING_REVIEW` | `REJECTED` | Security Analyst | Rejection reason required (e.g. `FALSE_POSITIVE`, `DUPLICATE`, `RISK_ACCEPTED`). |
| `REJECTED` | `PENDING_REVIEW` | Security Lead / Re-eval | Re-opened on new scan evidence or changed asset scope. |
| `APPROVED` | `DISPATCHED` | Dispatch Service | Successful API response from Jira/GitHub/ServiceNow. |
| `DISPATCHED` | *(Terminal)* | System | Immutable record. Cannot be transitioned backward. |

---

## 3. Module Design & Component Breakdown

```
c:\AI_Advisory\
├── ai_advisory/
│   ├── dispatch/                      # [NEW MODULE] Milestone 5 Core Package
│   │   ├── __init__.py
│   │   ├── models.py                  # ReviewState, DispatchTarget, SignoffRecord, DispatchPayload
│   │   ├── state_machine.py           # ReviewStateMachine enforcing valid transitions
│   │   ├── edit_distance.py           # Levenshtein distance & token overlap metrics
│   │   ├── audit_logger.py            # SHA-256 chained append-only JSONL audit ledger
│   │   ├── service.py                 # Unified DispatchService orchestrating signoff & dispatch
│   │   └── connectors/
│   │       ├── __init__.py
│   │       ├── base.py                # Abstract Base DispatchConnector
│   │       ├── jira_connector.py      # Atlassian Jira REST API v3
│   │       ├── github_connector.py    # GitHub Issues & PR API
│   │       ├── servicenow_connector.py# ServiceNow Table API
│   │       └── mock_connector.py      # Offline local JSON/MD file exporter
│   │
│   └── tests/
│       └── test_dispatch.py           # Pytest suite for state machine, connectors & audit log
│
├── api/
│   └── server.py                      # REST endpoints for review, approve, reject & dispatch
├── cli.py                             # CLI commands: signoff list/review & dispatch
└── static/
    ├── app.js                         # Front-end review & signoff modal / dispatch trigger
    └── index.html                     # "Analyst Sign-off & Dispatch" tab
```

---

## 4. Detailed Specification of Core Subcomponents

### A. Domain Models (`ai_advisory/dispatch/models.py`)

- `ReviewState`: Enum (`DRAFT`, `PENDING_REVIEW`, `APPROVED`, `REJECTED`, `DISPATCHED`).
- `DispatchTarget`: Enum (`JIRA`, `GITHUB_ISSUE`, `GITHUB_PR`, `SERVICENOW`, `MOCK_EXPORT`).
- `RejectionReason`: Enum (`FALSE_POSITIVE`, `DUPLICATE_REPORT`, `COMPENSATING_CONTROL_ACTIVE`, `RISK_ACCEPTED`, `OUT_OF_SCOPE`).
- `SignoffRecord`:
  - `item_id`: Unique identifier (`SEC-001`, `CLU-001`, `PATH-001`).
  - `item_type`: `FINDING`, `CORRELATION_CLUSTER`, or `ATTACK_PATH`.
  - `current_state`: Current `ReviewState`.
  - `ai_original_remediation`: Original AI-generated remediation text.
  - `human_edited_remediation`: Final approved text (or null if unedited).
  - `analyst_id`: Email or SSO handle of reviewer.
  - `analyst_notes`: Optional justification.
  - `rejection_reason`: Required if state is `REJECTED`.
  - `edit_distance_ratio`: Similarity score between AI draft and final human text (`0.0` to `1.0`).
  - `created_at` & `updated_at`: ISO 8601 timestamps.
  - `dispatch_records`: List of successful external dispatch receipts.
- `DispatchReceipt`:
  - `target`: `DispatchTarget`.
  - `external_id`: External issue key or URL (e.g. `SEC-1042`, `https://github.com/.../issues/12`).
  - `dispatched_at`: Timestamp.
  - `dispatched_by`: Analyst handle.

### B. Edit Distance & Drift Metric (`ai_advisory/dispatch/edit_distance.py`)

Computes classical token and character-level alignment to track human intervention without third-party dependencies:
- **Normalized Character Levenshtein Ratio**: $1.0 - \frac{\text{Levenshtein}(A, B)}{\max(\text{len}(A), \text{len}(B))}$
- **Token Jaccard Overlap**: $\frac{|T_A \cap T_B|}{|T_A \cup T_B|}$
- If `human_edited_remediation` is identical or empty, `edit_ratio = 1.0` (zero human modification).
- When analysts heavily rewrite hallucinated or ungrounded steps, `edit_ratio < 0.60`, alerting engineering to prompt drift.

### C. Cryptographic Audit Logger (`ai_advisory/dispatch/audit_logger.py`)

- Manages append-only JSONL file at `logs/dispatch_audit.jsonl`.
- Every entry contains:
  ```json
  {
    "event_id": "EVT-20261115-001",
    "timestamp": "2026-11-15T12:00:00Z",
    "item_id": "CLU-001",
    "event_type": "STATE_TRANSITION",
    "from_state": "PENDING_REVIEW",
    "to_state": "APPROVED",
    "analyst_id": "secops-lead@enterprise.com",
    "payload_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "previous_event_hash": "a1b2c3...",
    "current_event_hash": "d4e5f6..."
  }
  ```
- Prevents tampering: altering any audit line invalidates the subsequent SHA-256 chain.

### D. Enterprise Connectors (`ai_advisory/dispatch/connectors/`)

1. **Jira Connector (`jira_connector.py`)**:
   - Environment variables: `JIRA_URL`, `JIRA_USER_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY`.
   - Priority mapping:
     - SSVC `ACT` / CVSS $\ge 9.0$ $\rightarrow$ Jira `Highest`
     - SSVC `ATTEND` / CVSS $\ge 7.0$ $\rightarrow$ Jira `High`
     - SSVC `TRACK_STAR` $\rightarrow$ Jira `Medium`
     - SSVC `TRACK` $\rightarrow$ Jira `Low`
   - Generates structured markdown description with Root Cause, Assets, Mitre ATT&CK IDs, and Approved Remediation code.
2. **GitHub Connector (`github_connector.py`)**:
   - Environment variables: `GITHUB_TOKEN`, `GITHUB_REPOSITORY` (`org/repo`).
   - Issues: Dispatches formatted markdown with labels `security`, `ai-advisory`, `cve-*`.
   - Pull Requests: Can create a branch `fix/security-{item_id}` and commit approved remediation scripts or configs.
3. **ServiceNow Connector (`servicenow_connector.py`)**:
   - Environment variables: `SERVICENOW_INSTANCE`, `SERVICENOW_USER`, `SERVICENOW_PASSWORD`.
   - Posts to `/api/now/table/sn_si_incident` or `/api/now/table/incident`.
4. **Mock Connector (`mock_connector.py`)**:
   - Always available offline. Writes full signed dispatch bundle to `logs/dispatches/{target}_{item_id}.json`.

---

## 5. API Endpoints Specification

| Method | Endpoint | Description | Request Body / Params |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/advisory/signoff/items` | List all review items with state filtering | `?state=PENDING_REVIEW&item_type=CORRELATION_CLUSTER` |
| `GET` | `/api/advisory/signoff/{item_id}` | Retrieve signoff record, AI draft & diff | None |
| `POST` | `/api/advisory/signoff/{item_id}/transition` | Transition item state (`APPROVED`, `REJECTED`) | `{"target_state": "APPROVED", "analyst_id": "...", "edited_remediation": "...", "notes": "..."}` |
| `POST` | `/api/advisory/dispatch` | Dispatch approved item to external destination | `{"item_id": "CLU-001", "target": "JIRA", "dry_run": false}` |
| `GET` | `/api/advisory/signoff/audit-trail` | Verify and return cryptographic audit ledger | `?limit=50&item_id=CLU-001` |

---

## 6. CLI Command Specification

```bash
# 1. List pending items needing human signoff
python cli.py signoff list --state PENDING_REVIEW

# 2. View details of a specific item
python cli.py signoff view CLU-001

# 3. Approve an item with optional edited remediation
python cli.py signoff approve CLU-001 --analyst "lead@corp.com" --notes "Verified against production build"

# 4. Reject a false positive finding
python cli.py signoff reject SEC-005 --analyst "lead@corp.com" --reason FALSE_POSITIVE --notes "Compensating WAF rule active"

# 5. Dispatch approved item to Jira (dry-run or live)
python cli.py dispatch --item-id CLU-001 --target jira --dry-run
python cli.py dispatch --item-id CLU-001 --target jira

# 6. Verify audit trail integrity
python cli.py signoff audit-verify
```

---

## 7. Implementation Steps & Sequencing

```mermaid
sequenceDiagram
    autonumber
    participant Dev as Engineering
    participant Models as dispatch/models.py
    participant Audit as dispatch/audit_logger.py
    participant State as dispatch/state_machine.py
    participant Conn as dispatch/connectors/
    participant API as api/server.py
    participant CLI as cli.py
    participant UI as static/app.js

    Dev->>Models: 1. Define Pydantic Models & Enums
    Dev->>Audit: 2. Implement SHA-256 Chained Audit Logger
    Dev->>State: 3. Implement State Machine & Edit Distance
    Dev->>Conn: 4. Build Jira, GitHub, ServiceNow & Mock Connectors
    Dev->>API: 5. Expose REST Signoff & Dispatch Endpoints
    Dev->>CLI: 6. Add CLI Subcommands (signoff, dispatch)
    Dev->>UI: 7. Add Sign-off & Dispatch Modal in Console
    Dev->>Dev: 8. Execute Comprehensive Pytest Suite (Unit + Integration)
```

1. **Step 1: Domain Models & Schemas**: Create `ai_advisory/dispatch/models.py` with Pydantic v2 schemas.
2. **Step 2: Tamper-Evident Audit Logger & Edit Distance**: Implement `ai_advisory/dispatch/audit_logger.py` and `ai_advisory/dispatch/edit_distance.py`.
3. **Step 3: State Machine & Service**: Implement `ai_advisory/dispatch/state_machine.py` and `ai_advisory/dispatch/service.py`.
4. **Step 4: Enterprise Connectors**: Implement base class and connectors for Jira, GitHub, ServiceNow, and Mock exporter.
5. **Step 5: API Endpoints & Server Integration**: Connect router in `api/server.py`.
6. **Step 6: CLI Expansion**: Add `signoff` and `dispatch` commands in `cli.py`.
7. **Step 7: UI Enhancement**: Add "Review & Sign-Off" action drawer and dispatch buttons in `static/index.html` and `static/app.js`.
8. **Step 8: Verification Test Suite**: Create `ai_advisory/tests/test_dispatch.py` ensuring state boundary enforcement and 100% test pass rate.

---

## 8. Acceptance Criteria

- [ ] **State Machine Invariants**: Attempting to dispatch an unapproved item (`DRAFT`, `PENDING_REVIEW`, `REJECTED`) raises a strict `StateTransitionError` HTTP 400.
- [ ] **Edit Distance Tracking**: If an analyst modifies an AI draft, character Levenshtein ratio and token overlap are correctly computed and logged.
- [ ] **Cryptographic Audit Integrity**: Modifying or removing any row in `logs/dispatch_audit.jsonl` fails cryptographic verification (`audit-verify`).
- [ ] **Multi-Target Dispatch**: Approved items can be dispatched to Jira, GitHub, ServiceNow, or local mock file with identical structured metadata.
- [ ] **Test Coverage**: 100% test pass rate across new dispatch unit tests and all existing 76 platform tests.
- [ ] **Zero-Config Offline Fallback**: All dispatch endpoints function seamlessly in mock mode without requiring live external cloud credentials.
