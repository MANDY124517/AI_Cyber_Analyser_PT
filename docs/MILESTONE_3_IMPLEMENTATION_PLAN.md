# 🗺️ Milestone 3 Implementation Plan: Natural Language Query Engine over Findings (NL-to-Filter)

> **Status**: In Progress  
> **Target**: Enable security analysts, SOC responders, and CISOs to query finding inventories using conversational plain English, with a strict architectural guarantee: **The AI only compiles queries into structured filter ASTs; the deterministic execution engine queries the actual inventory.** Zero hallucinations.

---

## 1. Architectural Objective

Security teams frequently struggle with complex UI dropdowns and SQL/API syntax when asking triage questions like:
- *"Show all critical internet-facing findings in production with EPSS > 40%"*
- *"Find open findings with Log4j or remote code execution that are weaponized in KEV"*
- *"List high or critical vulnerabilities on payment or billing assets with P0 priority"*
- *"Which findings have broken authentication or IDOR in staging?"*

### The Deterministic Split Rule
Following the core design constraint of the platform:
- **Generative AI Layer owns (Query Compiler)**:
  - Parsing the natural-language question.
  - Resolving domain entities (e.g., "prod" $\rightarrow$ `environment: production`, "weaponized" $\rightarrow$ `cisa_kev_listed: true`, "high risk" $\rightarrow$ `composite_risk_score >= 80`).
  - Emitting a strongly-typed, schema-constrained **Structured Filter AST** (`StructuredFilterQuery`).
  - Generating a plain-language explanation of how the query was interpreted.
- **Deterministic Engine owns (Query Execution)**:
  - Validating the Filter AST against allowed fields and types.
  - Executing boolean filter logic (`AND`, `OR`, comparisons, contains, list inclusion) directly against the in-memory or database findings store.
  - Sorting and pagination.
  - Returning verified findings with exact evidence IDs.
  - **The model NEVER fabricates findings or hallucinates matches.**

---

## 2. Technical Deliverables

### Deliverable 1: Domain Models (`ai_advisory/models.py` & `Security/models.py`)
- `FilterOperator`: Supported operators (`EQ`, `NEQ`, `GT`, `GTE`, `LT`, `LTE`, `CONTAINS`, `IN`, `NOT_IN`, `BETWEEN`).
- `FilterField`: Queryable finding fields (`severity`, `cvss_score`, `epss_score`, `epss_percentile`, `cisa_kev_listed`, `asset`, `environment`, `category`, `status`, `priority_tier`, `ssvc_decision`, `composite_risk_score`, `component`, `title`, `finding_id`).
- `FilterClause`: A single filter condition (`field`, `operator`, `value`).
- `StructuredFilterQuery`: The compiled query object with `raw_query`, `logical_operator` (`AND`/`OR`), `clauses`, `explanation`, `sort_by`, `sort_order`, `limit`.
- `NLQueryResult`: The complete response containing the original query, compiled AST, plain-language interpretation, matched count, matched finding IDs, and matching finding records.

### Deliverable 2: Schema-Constrained Query Compiler (`ai_advisory/nl_query/compiler.py` & `prompts.py`)
- `NLQueryCompiler`:
  - Translates arbitrary user strings into a valid `StructuredFilterQuery`.
  - Supports live LLMs (Gemini, OpenAI, Ollama) using schema enforcement.
  - Includes a 100% deterministic offline heuristic compiler (`_heuristic_compile`) capable of recognizing severity levels, CVSS/EPSS numbers, KEV terms, environment tags, asset patterns, and category keywords without requiring an external LLM.

### Deliverable 3: Deterministic Query Executor (`ai_advisory/nl_query/executor.py`)
- `DeterministicQueryExecutor`:
  - Evaluates compiled filter clauses against in-memory `EnrichedFinding` or `SecurityFinding` records.
  - Supports numerical thresholds, string sub-matching, case-insensitive keyword searches, nested metadata lookups (e.g. `asset_context.environment`), and composite score ranges.
  - Returns strictly filtered findings with zero hallucination.

### Deliverable 4: Unified Pipeline Orchestrator (`ai_advisory/nl_query/pipeline.py`)
- `NLQueryPipeline`: Coordinates compilation and execution.
- Exposes `query(text: str, findings: List[Dict])` for both async and sync execution.

### Deliverable 5: REST API Endpoints (`Security/api/server.py`)
- `POST /api/query/natural-language`: Ingests `{"query": "..."}`, compiles filter AST, executes deterministically, and returns `NLQueryResult`.
- `POST /api/query/structured`: Accepts raw `StructuredFilterQuery` for programmatic API execution.
- `GET /api/query/fields`: Returns schema dictionary describing all filterable fields, types, and valid values.

### Deliverable 6: CLI Subcommand (`Security/cli.py`)
- `python Security/cli.py query "<natural-language-query>"`:
  - Renders compiled filter parameters in a Rich panel.
  - Displays matching findings in a formatted table with severity, EPSS, KEV, and asset metadata.
  - Supports `--export` to save results to JSON.

### Deliverable 7: Web Console Natural Language Search (`Security/static/`)
- Natural-language query input bar integrated directly into the console header / queue view.
- Preset query pill buttons for rapid CISO / Analyst exploration:
  - *"Critical & High in Production"*
  - *"CISA KEV Weaponized"*
  - *"EPSS > 30% Unpatched"*
  - *"Log4j & RCE Vulnerabilities"*
- Interactive Filter Pills: Renders the active compiled filter clauses (`[severity = CRITICAL] [environment = production]`) with a 1-click "Clear" button.
- Updates the active findings queue and metrics in real time.

### Deliverable 8: Automated Unit & API Tests
- `ai_advisory/tests/test_nl_query.py`: Tests heuristic compiler, field normalization, and deterministic executor logic across all operators.
- `Security/tests/test_nl_query_api.py`: Tests FastAPI endpoint contracts, execution against live findings, and structured query filtering.

---

## 3. Implementation Steps

1. **Step 1**: Define Pydantic query models in `ai_advisory/models.py` (and sync to `Security/models.py` and `Security/ai_advisory/models.py`).
2. **Step 2**: Create `ai_advisory/nl_query/` module:
   - `models.py` & `prompts.py`
   - `compiler.py` (LLM + offline heuristic compiler)
   - `executor.py` (Deterministic filter evaluator)
   - `pipeline.py` (Orchestrator)
   - `__init__.py`
3. **Step 3**: Replicate/sync module into `Security/ai_advisory/nl_query/`.
4. **Step 4**: Integrate REST API endpoints into `Security/api/server.py`.
5. **Step 5**: Add `query` subcommand to `Security/cli.py`.
6. **Step 6**: Update web console UI (`index.html`, `styles.css`, `app.js`) to provide natural-language query input, filter pills, and queue synchronization.
7. **Step 7**: Write and execute comprehensive automated test suites (`Security/tests` and `ai_advisory/tests`).
8. **Step 8**: Update documentation in `README.md` and commit all Milestone 3 features to Git.

