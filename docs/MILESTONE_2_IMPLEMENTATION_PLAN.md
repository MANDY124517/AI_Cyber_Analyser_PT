# 🗺️ Milestone 2 Implementation Plan: Attack-Path Chaining & Lateral Movement Analysis

> **Status**: In Progress  
> **Target**: Connect isolated, verified findings into deterministic, multi-hop kill chain narratives mapped to MITRE ATT&CK, highlighting critical defensive choke points.

---

## 1. Architectural Objective

In real-world security incidents, attackers rarely exploit a single vulnerability in isolation; they chain multiple minor or severe flaws into an **attack path**:
1. An unauthenticated edge proxy flaw (`Initial Access`)
2. Leaking internal service tokens via log poisoning or SSRF (`Credential Access`)
3. Pivoting to an internal database or cloud storage bucket (`Lateral Movement & Exfiltration`)

### The Deterministic Split Rule
Following the core design constraint from the project research report:
- **Deterministic Graph Engine owns**:
  - Topological connectivity (internet-facing vs. internal network zones)
  - Precondition/postcondition capability propagation (e.g. token leak $\rightarrow$ authenticated API abuse)
  - Multi-hop path traversal (depth-first search from boundary to crown jewels)
  - Mathematical **choke-point identification** (minimum cut / betweenness centrality)
- **Generative AI Layer owns**:
  - Translating the graph trajectory into an executive breach scenario narrative
  - Explaining the attacker's perspective step-by-step
  - Drafting defensive hunting queries (SIEM/EDR)
  - Explaining why remediating the choke point severs the chain

---

## 2. Technical Deliverables

### Deliverable 1: Domain Models (`ai_advisory/models.py` & `Security/models.py`)
- `AttackStage`: Enum covering Cyber Kill Chain stages (`INITIAL_ACCESS`, `EXECUTION`, `PERSISTENCE`, `PRIVILEGE_ESCALATION`, `CREDENTIAL_ACCESS`, `DISCOVERY`, `LATERAL_MOVEMENT`, `COLLECTION`, `EXFILTRATION`, `IMPACT`).
- `AttackHop`: Represents a single node in a chain, linking a `finding_id`, `asset`, `stage`, MITRE technique (`T1190`, etc.), prerequisite, and attacker gain.
- `AttackPath`: Ordered sequence of `AttackHop`s from Initial Access to Crown Jewel, identifying the `choke_point_finding_id` and composite risk score.
- `AttackPathNarrative`: LLM-generated narrative with executive brief, step walkthrough, choke-point justification, and detection guidance.
- `AttackPathReport`: Aggregate report of all discovered attack paths, key choke points, and summary metrics.

### Deliverable 2: MITRE ATT&CK Taxonomy Engine (`ai_advisory/attack_path/mitre_mapper.py`)
- Maps vulnerability categories (`CVE`, `XSS`, `SSRF`, `SQL Injection`, `Secret Leak`, `IDOR/BOLA`, `Security Misconfiguration`, `Exposed Services`) and evidence keywords to standard MITRE Enterprise ATT&CK technique IDs and tactics.

### Deliverable 3: Deterministic Attack-Graph Builder (`ai_advisory/attack_path/chain_builder.py`)
- Ingests a list of `SecurityFinding`s and evaluates capability transitions:
  - **Zone 0 (Internet Ingress)**: Findings on public assets with RCE, SSRF, SQLi, or auth bypass.
  - **Zone 1 (Core Application & Microservices)**: Findings granting internal tokens, memory access, or privilege escalation.
  - **Zone 2 (Crown Jewels & Data Stores)**: S3/GCS buckets, databases, customer PII registries, or identity stores.
- Connects edges based on asset relationships, component dependencies, and credential capabilities.
- Detects multi-hop paths ($2 \le \text{hops} \le 5$).
- Identifies **Choke Points**: The single node whose removal maximizes path disruption.

### Deliverable 4: AI Narrative Generator (`ai_advisory/attack_path/narrative.py` & `prompts.py`)
- Generates grounded, evidence-based breach stories following prompt isolation rules.
- Includes 100% offline deterministic heuristic fallback for zero-cost / offline execution.

### Deliverable 5: Unified Pipeline & REST API
- `AttackPathPipeline` in `ai_advisory/attack_path/pipeline.py`.
- REST endpoints in `Security/api/server.py`:
  - `POST /api/attack-paths/generate`
  - `POST /api/attack-paths/generate-with-narrative`
  - `GET /api/attack-paths`
  - `GET /api/attack-paths/{path_id}`

### Deliverable 6: Terminal CLI Tooling (`Security/cli.py`)
- `python Security/cli.py attack-paths`: Displays visual Unicode kill chain diagrams, stage badges, choke point highlights, and composite scores.

### Deliverable 7: Web Console Attack-Path Visualization (`Security/static/`)
- Header button: "Attack Paths".
- Dedicated Attack Paths Modal with visual node timeline, choke point banners, and step-by-step walkthrough.

### Deliverable 8: Comprehensive Automated Tests
- `ai_advisory/tests/test_attack_path.py` (chain builder, MITRE mapper, choke points, narrative fallback).
- `Security/tests/test_attack_path_api.py` (FastAPI lifecycle and endpoint contract validation).

---

## 3. Implementation Steps

1. **Step 1**: Define Pydantic models in `ai_advisory/models.py` (sync to `Security/models.py`).
2. **Step 2**: Create `ai_advisory/attack_path/` module (`mitre_mapper.py`, `chain_builder.py`, `prompts.py`, `narrative.py`, `pipeline.py`).
3. **Step 3**: Replicate/sync module into `Security/ai_advisory/attack_path/`.
4. **Step 4**: Integrate REST API endpoints into `Security/api/server.py`.
5. **Step 5**: Add `attack-paths` subcommand to `Security/cli.py`.
6. **Step 6**: Update web console (`index.html`, `styles.css`, `app.js`) to display attack path flow diagrams and choke point banners.
7. **Step 7**: Write and execute comprehensive pytest test suites (`Security/tests` and `ai_advisory/tests`).
8. **Step 8**: Commit and verify zero regressions.

