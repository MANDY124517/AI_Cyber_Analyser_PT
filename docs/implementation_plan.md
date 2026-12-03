# Implementation Plan: Cybersecurity AI Findings Analysis Prototype

Build a small, independent cybersecurity AI prototype that ingests mock security findings (CVEs, XSS, BOLA, Misconfigurations, Exposed Services, SSL/TLS, etc.), processes them through a structured AI layer, generates dual-audience structured JSON analyses, and presents findings in both an interactive SOC-grade web UI and machine-readable exports.

## Proposed Architecture & Components

```mermaid
graph LR
    subgraph Input ["1. Ingestion / Dataset"]
        MockData["Mock Findings Dataset<br/>(15 Diverse Real-World Scenarios)"]
        CustomInput["Custom Finding Sandbox<br/>(JSON / Raw Scanner Input)"]
    end

    subgraph Pipeline ["2. AI Processing Layer"]
        PromptEngine["Structured Prompt Engine<br/>& Schema Enforcer"]
        LLMProvider["Multi-Backend AI Engine<br/>(Gemini / OpenAI / Local / Rule-Engine)"]
        Validator["Pydantic Output Validation<br/>& Confidence Scoring"]
    end

    subgraph Output ["3. Structured AI Output"]
        JSONOutput["Standardized JSON Schema<br/>- Executive Summary<br/>- Developer Explanation<br/>- Impact & Evidence<br/>- Remediation & Code Patch<br/>- Confidence Reasoning"]
    end

    subgraph Consumption ["4. Delivery & Integration"]
        WebDashboard["Modern Dark-Mode SOC UI<br/>(KPIs, Dual Views, Filters)"]
        RESTAPI["FastAPI REST Endpoints<br/>(/api/findings, /api/analyze)"]
        ExportEngine["Export Formats<br/>(JSON, Markdown, Executive HTML)"]
    end

    MockData --> PromptEngine
    CustomInput --> PromptEngine
    PromptEngine --> LLMProvider
    LLMProvider --> Validator
    Validator --> JSONOutput
    JSONOutput --> WebDashboard
    JSONOutput --> RESTAPI
    JSONOutput --> ExportEngine
```

---

## Proposed Changes

### 1. Mock Security Dataset (`data/findings.json`)
#### [NEW] [findings.json](file:///c:/Security/data/findings.json)
Create 15 realistic, sanitized cybersecurity findings covering:
- **CVEs / RCE**: `CVE-2021-44228` (Log4Shell in User-Agent header)
- **API Security / BOLA / IDOR**: Broken Object Level Authorization on `/api/v1/invoices/{id}`
- **Web App Vulnerabilities**: Stored XSS in user bio/comments, Time-based Blind SQLi on `/api/catalog/search`
- **Cloud & Storage Misconfigurations**: World-readable Cloud Storage bucket exposing customer PII
- **Exposed Services**: Unauthenticated Redis on `0.0.0.0:6379`, Exposed Kubernetes Kubelet/Dashboard
- **Cryptographic & SSL/TLS Issues**: Deprecated TLS 1.0/1.1 with weak 3DES ciphers on payment checkout
- **Secrets & Credential Leaks**: Leaked Stripe & AWS API secret keys bundled in production React client JS
- **Network / SSRF**: Server-Side Request Forgery via webhook preview querying AWS IMDS `169.254.169.254`
- **Authentication & Token Flaws**: JWT 'none' algorithm bypass on authorization header
- **Path Traversal**: Arbitrary local file inclusion on `/download?file=../../../../etc/passwd`
- **CORS Misconfiguration**: Wildcard origin reflection with `Access-Control-Allow-Credentials: true`
- **Rate Limiting & Brute Force**: Unrestricted login/password reset endpoint leading to credential stuffing
- **Insecure Deserialization**: Python pickle payload execution in session token cookie

### 2. Domain Models & Structured Schemas (`models.py`)
#### [NEW] [models.py](file:///c:/Security/models.py)
Define strong Pydantic v2 schemas:
- `SecurityFinding`: Ingestion finding schema (id, title, category, severity, cve_id, cvss_score, asset, endpoint, evidence, scanner_output, raw_headers, timestamps).
- `ImpactAnalysis`: Technical impact, business impact, blast radius/scope.
- `RemediationPlan`: Immediate mitigation, permanent architectural fix, code diff/config patch, verification steps.
- `FindingAnalysis`: Complete structured AI analysis:
  - `explanation`
  - `impact` (ImpactAnalysis)
  - `evidence_interpretation`
  - `recommended_remediation` (RemediationPlan)
  - `executive_summary`
  - `developer_oriented_explanation`
  - `confidence_score` & `confidence_reasoning`
  - `remediation_effort` ("Low" | "Medium" | "High")
  - `suggested_priority` ("Critical" | "High" | "Medium" | "Low")
  - `owasp_category` & `mitre_tactics_techniques`
- `EnrichedFinding`: Finding + Analysis.
- `BatchReport`: Aggregate security metrics, risk posture, and findings list.

### 3. AI Processing Layer (`pipeline/ai_engine.py` & `pipeline/prompts.py`)
#### [NEW] [prompts.py](file:///c:/Security/pipeline/prompts.py)
System prompts and few-shot formatting designed for cybersecurity analysis, enforcing strict JSON output adherence and dual-audience separation.

#### [NEW] [ai_engine.py](file:///c:/Security/pipeline/ai_engine.py)
Engine supporting:
- Multi-provider LLM connector (OpenAI / Gemini / Anthropic / Ollama / Local HTTP) when API keys are set.
- Built-in High-Fidelity Cybersecurity Intelligence Analyzer (deterministic fallback engine) with expert heuristics and realistic deep technical/executive outputs so the prototype runs flawlessly out-of-the-box offline or without API credits.
- Schema validation and automated JSON recovery parsing.

### 4. CLI & Pipeline Orchestration (`pipeline/runner.py`, `cli.py`)
#### [NEW] [runner.py](file:///c:/Security/pipeline/runner.py)
Batch orchestrator that iterates over datasets, runs the AI engine, validates outputs, computes risk aggregates, and writes reports.

#### [NEW] [cli.py](file:///c:/Security/cli.py)
Rich CLI utility with commands to:
- `python cli.py list`: Display table of all findings.
- `python cli.py analyze --id SEC-001`: Analyze single finding and print structured output.
- `python cli.py batch --export report.json`: Run full pipeline and save output.
- `python cli.py report --format markdown`: Print markdown report.

### 5. Backend REST API (`api/server.py`)
#### [NEW] [server.py](file:///c:/Security/api/server.py)
FastAPI application serving:
- `/api/findings` (list all findings with status)
- `/api/findings/{id}` (fetch single raw & analyzed finding)
- `/api/analyze/{id}` (trigger AI analysis for finding)
- `/api/analyze-all` (batch analysis with streaming / batch result)
- `/api/analyze-custom` (analyze ad-hoc finding payload)
- `/api/report` (get aggregated summary report JSON)
- `/api/export/{format}` (download JSON, Markdown, HTML)
- Static files mounting for the dashboard web UI.

### 6. Interactive SOC Dashboard UI (`static/index.html`, `static/styles.css`, `static/app.js`)
#### [NEW] [index.html](file:///c:/Security/static/index.html)
#### [NEW] [styles.css](file:///c:/Security/static/styles.css)
#### [NEW] [app.js](file:///c:/Security/static/app.js)
A cyber-security-themed dashboard featuring:
- **KPI Metrics Bar**: Total Findings, Critical/High breakdown, Average Confidence, Remediation workload distribution.
- **Search & Filter Matrix**: Search bar, Severity filters (Critical, High, Medium, Low), Category filters (CVE, XSS, BOLA, Cloud, SSL, etc.), Status filters (Analyzed / Pending).
- **Interactive Dual-Audience Finding Inspector**:
  - **Raw Finding Inspector**: Asset information, CVE tag, CVSS score, endpoint, raw HTTP/scanner evidence.
  - **Structured AI View**:
    - **Executive Summary View**: Non-technical summary, business risk, priority recommendation.
    - **Developer View**: Root cause analysis, code diff/patch, config recommendations, verification steps.
    - **Evidence Interpretation**: Detailed reasoning of what the scanner output proves.
    - **Confidence Score & Reasoning**: Transparent explanation of why the AI assigned its confidence rating.
    - **OWASP & MITRE ATT&CK Badges**.
- **Interactive Sandbox / Custom Finding Tester**: Form to input any custom vulnerability JSON/text and get instant structured AI analysis.
- **Report Exporter**: Export as structured JSON for security platform integration, Markdown, or print-ready Executive summary.

### 7. Documentation & Architecture Guide (`docs/APPROACH.md`, `README.md`)
#### [NEW] [README.md](file:///c:/Security/README.md)
#### [NEW] [APPROACH.md](file:///c:/Security/docs/APPROACH.md)
Comprehensive explanation of:
- Dataset design & sanitization strategy.
- Prompt engineering & schema validation pipeline.
- Dual-audience translation methodology (Executive vs Developer).
- Integration blueprints for SIEM/SOAR/ASPM pipelines.
- How to run, test, and extend the prototype.

---

## Verification Plan

### Automated Tests
- Create unit test suite `tests/test_pipeline.py`:
  - Verify loading of all 15 mock findings.
  - Test AI processing layer across all findings to ensure 100% schema conformance.
  - Validate that every generated output contains all 7 required fields (`explanation`, `impact`, `evidence_interpretation`, `recommended_remediation`, `executive_summary`, `developer_oriented_explanation`, `confidence_reasoning`).
  - Test custom finding analysis endpoint.
  - Test export endpoints (JSON, Markdown).

### Manual Verification & UI Validation
1. Launch FastAPI backend on `http://127.0.0.1:8000`.
2. Open the dashboard in browser to verify:
   - All 15 findings are listed with proper badges and severity coloring.
   - Batch analysis runs cleanly.
   - Finding details display both Executive and Developer views.
   - Custom finding sandbox analyzes input and displays valid structured JSON.
   - Exporting JSON produces valid, well-formed schema.
