# Enterprise Evolution & Well-Trained ML Implementation Plan

> **Document Scope:** Step-by-step micro-sprint plan covering Supervised ML (`scikit-learn` / `XGBoost`), Posture Drift Analytics, Async Database Persistence Layer, Multi-Tenancy & RBAC, and RAG Vector Knowledge Base.  
> **Target File Integration:** Extends Phases 0–2 & Milestones 1–6 ([PROJECT_PHASE_PLAN.md](file:///c:/AI_Advisory/docs/PROJECT_PHASE_PLAN.md)).  
> **Design Strategy:** Divided into **13 small, atomic parts**. Each part modifies a bounded set of files and has an explicit verification command so errors are caught locally before advancing.

---

## 1. Execution Rules (Zero-Error Guardrails)

Before executing any part below, enforce these invariants:
1. **Never break offline/CI tests:** Existing tests (`106` offline tests) must remain passing after every single part.
2. **Pre-check wheels before pinning:** Verify Python runtime compatibility (currently `.venv` uses Python 3.14; verify binary wheel availability for `scikit-learn`, `xgboost`, `asyncpg`, `chromadb` or run inside Python 3.12/3.13 container target before locking versions).
3. **Preserve Deterministic Verdict Ownership:** ML probabilities (`false_positive_probability`) and RAG passages remain strictly **advisory**. Deterministic rules (`grounding/evaluator.py`) and HITL sign-off (`ai_advisory/dispatch/`) always retain authority.
4. **Never commit raw credentials or downloaded multi-MB datasets:** Store fetched raw datasets under `data/training/` (gitignored) and trained binary artifacts under `logs/models/` (gitignored).

---

## 2. Dataset Discovery, Sources & Training Preparation Guide

The current `SupervisedFPClassifier` uses pure-Python L2 logistic regression / cold-start priors because `logs/signoff_records.json` starts with small sample counts. To train a high-precision, well-calibrated **`scikit-learn` / `XGBoost`** model, combine **external empirical vulnerability datasets** with **internal analyst override feedback**.

### 2.1 Recommended Public Datasets (Where to Find Them)

| Dataset | Source URL & Format | Size / Refresh | Label Signal / Feature Contribution |
|---|---|---|---|
| **1. OWASP Benchmark (Java v1.2)** | [OWASP-Benchmark/BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) — `expectedresults-1.2.csv` | ~2,740 labeled SAST test cases | **True Positive (`y=0`) vs. False Positive (`y=1`)** ground truth per CWE (`real vulnerability` = `true`/`false`). Ideal for learning SAST false-positive patterns when scanned with tools (e.g., ZAP/Semgrep/SpotBugs). |
| **2. FIRST.org EPSS Daily Scores** | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (historical: `epss_scores-YYYY-MM-DD.csv.gz`) | ~250,000+ CVEs (Daily CSV.gz) | Continuous empirical exploitation probability (`epss`) and `percentile` for feature calibration. |
| **3. CISA KEV Catalog** | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | ~1,200+ active CVEs (JSON) | Definitive active-exploitation anchor (`cisa_kev_listed = True` &rarr; `y=0` actionable true positive). |
| **4. NVD CVE API v2.0** | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Live paginated JSON (`resultsPerPage=2000`) | Authoritative CVSS v3.1/v4.0 metrics (Attack Vector `AV:N`/`AV:L`, Complexity, Privileges Required, User Interaction), CWE IDs, and CPE affected-product telemetry. |
| **5. Exploit-DB Metadata (`files_exploits.csv`)** | `https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv` | ~45,000+ PoC records (CSV) | Public PoC availability & `verified` exploit flag; join on CVE identifiers in the `codes` column. |
| **6. Internal Analyst Overrides (Milestone 5)** | Local `logs/signoff_records.json` + `data/findings.json` | Grows continuously | **Highest-value domain signal:** analyst rejections (`FALSE_POSITIVE`, `DUPLICATE_REPORT`, `COMPENSATING_CONTROL_ACTIVE`, `OUT_OF_SCOPE` &rarr; `y=1`) vs approvals (`APPROVED`/`DISPATCHED` &rarr; `y=0`) plus `edit_distance_ratio`. |

### 2.2 How to Construct & Label the Unified Training Dataset

1. **Positive/Actionable Class (`label = 0`, True Positive — Keep/Patch):**
   - CISA KEV entries + high-EPSS CVEs (`epss >= 0.40`) joined with NVD CVSS vectors and Exploit-DB `verified=1`.
   - OWASP Benchmark cases marked `real vulnerability = true` scanned by your SAST/DAST scanner.
   - Internal `SignoffRecord` items in `APPROVED` or `DISPATCHED`.
2. **Noise Class (`label = 1`, False Positive / Non-Actionable — Suggest Suppression Review):**
   - OWASP Benchmark cases flagged by a scanner where `expectedresults-1.2.csv` marks `real vulnerability = false` (true scanner false positives!).
   - Low-impact / informational / unreachable CVE pairs (e.g., `AV:L`/`PR:H`, `epss < 0.01`, `has_kev = False`, `has_exploitdb = False`, non-production environment tags).
   - Internal `SignoffRecord` items in `REJECTED` (`FALSE_POSITIVE`, `DUPLICATE_REPORT`, `COMPENSATING_CONTROL_ACTIVE`, `OUT_OF_SCOPE`).
3. **Preventing Data Leakage:**
   - Group stratified splits by **CVE ID / CWE family + asset** (`StratifiedGroupKFold`) so identical CVEs or duplicated findings do not appear in both train and validation folds.
   - Sample weight internal analyst overrides higher (`sample_weight = 3.0`) than public synthetic/benchmark priors (`sample_weight = 1.0`) once internal labeled samples reach `>= 50`.

---

## 3. Track A — Supervised ML (`scikit-learn` / `XGBoost`) & Posture Drift (Parts 1–4)

### Part 1: ML Environment & Dependency Verification
- **Goal:** Verify binary compatibility for ML libraries cleanly without breaking existing `.venv`.
- **Actions:**
  1. Check wheel availability for `scikit-learn`, `xgboost`, `pandas`, `numpy`, `joblib` against active Python version (`3.14` vs `3.12`/`3.13` Docker base).
  2. Add optional `[ml]` dependency group in `pyproject.toml` (and pin compatible versions in `requirements-ml.txt` or `Dockerfile` Python `3.12-slim`) so lightweight core installs remain intact while full ML training works cleanly.
- **Verification Gate:** `python -c "import sklearn, xgboost, joblib, pandas; print(sklearn.__version__, xgboost.__version__)"` exits `0`.

### Part 2: Public Dataset Downloader & Normalizer (`scripts/fetch_training_datasets.py`)
- **Goal:** Deterministically fetch and cache external datasets locally under `data/training/`.
- **Actions:**
  1. Add `.gitignore` entry for `data/training/` and `logs/models/`.
  2. Implement `scripts/fetch_training_datasets.py` using `httpx` with SHA-256 caching and retry backoff to download:
     - `epss_scores-current.csv.gz`
     - `known_exploited_vulnerabilities.json`
     - `files_exploits.csv`
     - `expectedresults-1.2.csv` (OWASP Benchmark)
     - Optional `--nvd-pages N` fetcher for NVD API 2.0 (`NVD_API_KEY` env var supported).
  3. Create `ai_advisory/analytics/dataset_builder.py` to join sources by `cve_id` / `cwe_id`, merge internal `SignoffRecord` overrides, emit standardized Parquet/CSV (`data/training/fp_training_dataset.csv`), and validate zero `NaN` target labels.
- **Verification Gate:** Unit test builds balanced sample dataset (`>= 500` rows with offline fixture + optional live fetch) and passes strict schema assertions.

### Part 3: Calibrated `scikit-learn` / `XGBoost` Trainer & Inference Upgrade (`ai_advisory/analytics/fp_classifier.py`)
- **Goal:** Upgrade `SupervisedFPClassifier` with a `scikit-learn` `ColumnTransformer` + `XGBClassifier` (fallback `HistGradientBoostingClassifier` / pure-Python logistic regression) wrapped in `CalibratedClassifierCV`.
- **Actions:**
  1. Engineer structured numeric + categorical features: `cvss_score`, `epss_score`, `epss_percentile`, `cisa_kev_listed`, `has_exploitdb_poc`, `cvss_attack_vector`, `is_internet_facing`, `is_non_prod_env`, `has_payload_evidence`, `edit_distance_delta`, `category`, `discovery_tool`.
  2. Train with `StratifiedGroupKFold(n_splits=5)` cross-validation, optimizing **ROC-AUC** and **Brier Score** (`CalibratedClassifierCV(method="isotonic"|"sigmoid")`).
  3. Persist full `sklearn.pipeline.Pipeline` + metadata via `joblib.dump()` to `logs/models/fp_classifier.joblib`, retaining `fp_model.json` pure-Python fallback if ML packages are absent.
  4. Enforce quality gate before overwriting active model: reject deployment if validation `roc_auc < 0.80` or `brier_score > 0.20`.
- **Verification Gate:** `pytest ai_advisory/tests/test_analytics.py -v` validates CV metrics, model save/reload parity (`abs(p1 - p2) < 1e-6`), and SHAP/permutation feature reason extraction.

### Part 4: Enhanced Posture Drift & SLA Breach Telemetry (`ai_advisory/analytics/posture_drift.py`)
- **Goal:** Upgrade drift analytics from two-snapshot comparison to multi-release time-series tracking and SLA compliance.
- **Actions:**
  1. Add `sla_compliance_rate` (% of resolved items closed within `Priority` SLA hours: `P0 <= 24h`, `P1 <= 72h`, `P2 <= 168h`, `P3 <= 720h`) to `MTTRBreakdown`.
  2. Add `mttr_by_team` and `mttr_by_category` breakdowns using `FindingMetadata.owner` and `SecurityFinding.category`.
  3. Add time-series endpoint `GET /api/analytics/posture-drift/trend?limit=12` returning chronological risk/finding/MTTR points for frontend trend charts.
- **Verification Gate:** Unit tests assert exact SLA compliance rates and time-series ordering across 4 synthetic release snapshots.

---

## 4. Track B — Async Database Persistence Layer (Parts 5–7)

### Part 5: Async SQLAlchemy Setup, Models & Alembic Migrations
- **Goal:** Replace volatile Python dicts and flat JSON files with durable async storage (`sqlite+aiosqlite` locally, `postgresql+asyncpg` in production).
- **Actions:**
  1. Add `sqlalchemy[asyncio]`, `aiosqlite`, `asyncpg`, and `alembic` to dependencies.
  2. Create `db/session.py` (`create_async_engine`, `async_sessionmaker`, `get_db_session()` FastAPI dependency driven by `DATABASE_URL`).
  3. Create `db/orm_models.py` defining core tables:
     - `findings` (PK `id`, JSONB/JSON `evidence`, `threat_intel`, `prioritization`, `analysis`, `next_checks`, `tenant_id`, timestamps)
     - `correlation_clusters`, `attack_paths`, `signoff_records`, `audit_events` (preserving SHA-256 hash chain!), `posture_snapshots`, `fp_model_registry`.
  4. Initialize `alembic/` with initial baseline migration `001_initial_schema.py`.
- **Verification Gate:** `alembic upgrade head` creates clean SQLite DB and schema inspection passes.

### Part 6: Repository Pattern & Flat-File Migration Script
- **Goal:** Build transactional repository classes decoupled from FastAPI routes, plus one-time backfill for existing local data.
- **Actions:**
  1. Create `db/repositories.py` (`FindingRepository`, `SignoffRepository`, `AnalyticsRepository`) with async CRUD + row locking (`FOR UPDATE` on Postgres / lock on SQLite) during audit-chain appends (`SEC-04`).
  2. Write `scripts/migrate_json_to_db.py` importing existing `data/findings.json`, `logs/signoff_records.json`, `logs/dispatch_audit.jsonl`, and `logs/posture_snapshots.json` idempotently while re-verifying SHA-256 hash chain integrity.
- **Verification Gate:** Run backfill into temp SQLite file and assert 100% row count match + `AuditLogger.verify_integrity()` equality.

### Part 7: Cut Over `api/server.py` to Database Repositories & Lifespan Hooks
- **Goal:** Eliminate global in-memory `state`, `correlation_clusters`, and `attack_paths_store` dicts and fix `@app.on_event("startup")` (`TECH-01`).
- **Actions:**
  1. Refactor `api/server.py` startup/shutdown to FastAPI `lifespan` async context manager (eliminating deprecation warnings and cleanly disposing DB engines).
  2. Inject DB sessions into `/api/findings*`, `/api/correlation/*`, `/api/attack-paths/*`, `/api/advisory/signoff/*`, and `/api/analytics/*` routes, while preserving synchronous CLI support via a thin sync wrapper or `asyncio.run()`.
  3. Add data normalization fixes during DB write (`DATA-01` `.upper()` ID normalization + threat-intel enrichment on `/api/findings/import`).
- **Verification Gate:** Restart `TestClient(app)` across two separate app instances sharing the same temp SQLite DB and verify findings, sign-offs, and snapshots persist across restarts.

---

## 5. Track C — Multi-Tenancy, RBAC & Granular API Keys (Parts 8–10)

### Part 8: Tenant, User & Hashed API Key Models
- **Goal:** Add first-class tenant and authorization schemas cleanly separated from triage logic.
- **Actions:**
  1. Add ORM models in `db/orm_models.py`:
     - `Tenant(id, slug, name, is_active, created_at)`
     - `User(id, tenant_id, email, role, is_active)`
     - `ApiKey(id, tenant_id, key_prefix, key_hash_sha256, role, scopes, expires_at, revoked_at)` — never store plaintext secrets!
  2. Seed default `default` tenant when booting in local standalone mode so single-user workflows remain frictionless.
- **Verification Gate:** Migration `002_tenancy_rbac.py` applies cleanly; unit test verifies raw tokens cannot be recovered from DB hashes.

### Part 9: Upgrade `api/auth.py` with Scoped AuthContext & Role Dependencies
- **Goal:** Replace single shared `API_AUTH_TOKEN` check with granular RBAC without breaking dev/CI tests.
- **Actions:**
  1. Define `Role(str, Enum)`: `ADMIN`, `SEC_ANALYST`, `DEVELOPER_READONLY`.
  2. Update `api/auth.py` to return an `AuthContext(tenant_id, actor_id, role, scopes)`:
     - Look up `Authorization: Bearer` / `X-API-Key` against hashed `api_keys` table first.
     - Retain `hmac.compare_digest` fallback against `API_AUTH_TOKEN` (mapped to `default` tenant + `ADMIN` role) when explicitly enabled or in standalone dev mode.
  3. Add `require_roles(...)` dependency factory enforcing:
     - `DEVELOPER_READONLY`: `GET` findings, clusters, attack paths, next checks, reports.
     - `SEC_ANALYST`: `POST /api/analyze*`, NL queries, sign-off approve/reject, dispatch.
     - `ADMIN`: `/api/findings/import`, `DELETE`, model training, API key lifecycle.
- **Verification Gate:** `tests/test_auth.py` confirms `403 Forbidden` when a `DEVELOPER_READONLY` token calls `POST /api/advisory/dispatch` or `DELETE /api/findings`.

### Part 10: Tenant Isolation Enforcement & Key Management Endpoints
- **Goal:** Guarantee zero cross-tenant data leakage across queries, clusters, sign-offs, and dispatches.
- **Actions:**
  1. Require `tenant_id` filtering on every repository query (`WHERE tenant_id = :tenant_id`), including composite ID keys `(tenant_id, finding_id)`.
  2. Add admin-only endpoints: `POST /api/admin/tenants`, `POST /api/admin/api-keys` (returns raw secret once on creation), `DELETE /api/admin/api-keys/{id}`.
- **Verification Gate:** Cross-tenant integration test proves Tenant A token cannot `GET`, `analyze`, `correlate`, `signoff`, or `delete` Tenant B findings (`404 Not Found`).

---

## 6. Track D — RAG Vector Knowledge Base & Live NVD Stream (Parts 11–13)

### Part 11: Vector Store Adapter (`ChromaDB` / `pgvector`) & Embedding Abstraction
- **Goal:** Create a pluggable vector store behind a strict interface (`ai_advisory/rag/store.py`) supporting ChromaDB locally and PostgreSQL `pgvector` in production.
- **Actions:**
  1. Add `chromadb` (or `sentence-transformers` / Ollama embeddings `/api/embeddings`) behind an `EmbeddingProvider` interface with deterministic offline TF-IDF/hashed-vector fallback for air-gapped tests.
  2. Define `KnowledgeChunk(chunk_id, source_type, tenant_id, cve_id, cwe_id, title, content, metadata)` where `source_type` is `NVD_ADVISORY`, `APPROVED_REMEDIATION`, or `RUNBOOK`.
- **Verification Gate:** Unit test inserts 5 sample chunks and retrieves top-$k$ nearest neighbors deterministically offline.

### Part 12: Live NVD 2.0 Feed & Approved Playbook Indexer (`ai_advisory/rag/indexer.py`)
- **Goal:** Automatically ingest authoritative remediation history and live CVE advisories.
- **Actions:**
  1. Index every `APPROVED`/`DISPATCHED` `SignoffRecord` (`human_edited_remediation or ai_original_remediation`, tagged with `tenant_id` and category/CWE) upon Milestone 5 transition.
  2. Implement incremental NVD API 2.0 sync job (`lastModStartDate` / `lastModEndDate` watermark stored in DB) indexing CVE descriptions, affected CPEs, and official patch references.
- **Verification Gate:** Mocked NVD 2.0 sync indexes CVEs idempotently (re-running updates chunks without duplicating records).

### Part 13: Grounded Prompt Injection Defense & Advisory Context Injection
- **Goal:** Inject retrieved RAG passages into `pipeline/prompts.py` without allowing retrieved text to cause hallucinations or prompt injection.
- **Actions:**
  1. Modify `CybersecurityAIEngine` (`pipeline/ai_engine.py`) and `ClusterNarrator` to retrieve top-3 tenant-scoped reference playbooks / NVD advisories matching the finding's CVE/category.
  2. Wrap retrieved chunks in an untrusted reference block: `<<<RETRIEVED_REFERENCE_ONLY>>>` instructing the LLM to use retrieved patches *only* as architectural patterns while citing **only** assets, IPs, ports, and CVEs verified in `<target_evidence_untrusted>`.
  3. Pass final outputs through `GroundingEvaluator` (`grounding/evaluator.py`) so ungrounded CVEs/IPs from unrelated RAG chunks are blocked by `RULE-03` / `RULE-04` / `RULE-05`.
- **Verification Gate:** Grounding regression suite confirms injected hostile text inside a mocked NVD description cannot override verdict fields or leak unrelated IPs/CVEs.

---

## 7. Quick Execution Checklist (Part Order)

| Part | Track | Primary Files | Verification Command |
|---|---|---|---|
| **1** | ML | `pyproject.toml`, `requirements-ml.txt` | `python -c "import sklearn, xgboost, joblib"` |
| **2** | ML | `scripts/fetch_training_datasets.py`, `ai_advisory/analytics/dataset_builder.py` | `pytest ai_advisory/tests/test_dataset_builder.py` |
| **3** | ML | `ai_advisory/analytics/fp_classifier.py` | `pytest ai_advisory/tests/test_analytics.py` |
| **4** | Analytics | `ai_advisory/analytics/posture_drift.py`, `api/server.py` | `pytest ai_advisory/tests/test_analytics.py` |
| **5** | DB | `db/session.py`, `db/orm_models.py`, `alembic/` | `alembic upgrade head` |
| **6** | DB | `db/repositories.py`, `scripts/migrate_json_to_db.py` | `pytest tests/test_db_migration.py` |
| **7** | DB | `api/server.py` (`lifespan` + DB repos) | `pytest tests/test_pipeline.py tests/test_auth.py` |
| **8** | RBAC | `db/orm_models.py`, `alembic/versions/002_tenancy_rbac.py` | `alembic upgrade head` |
| **9** | RBAC | `api/auth.py`, `api/server.py` | `pytest tests/test_auth.py` |
| **10** | RBAC | `db/repositories.py`, `api/server.py` | `pytest tests/test_tenancy_isolation.py` |
| **11** | RAG | `ai_advisory/rag/store.py` | `pytest ai_advisory/tests/test_rag_store.py` |
| **12** | RAG | `ai_advisory/rag/indexer.py`, `ai_advisory/dispatch/service.py` | `pytest ai_advisory/tests/test_rag_indexer.py` |
| **13** | RAG | `pipeline/prompts.py`, `pipeline/ai_engine.py`, `grounding/evaluator.py` | `pytest tests/test_grounding.py tests/test_hallucination_suite.py` |
