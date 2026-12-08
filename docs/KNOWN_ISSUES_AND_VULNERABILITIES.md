# Known Issues, Bugs & Security Vulnerabilities Backlog

> **Last Audited:** 2026-12-08  
> **Scope:** Full-stack audit & remediation across `pipeline/`, `schema/`, `api/`, `ai_advisory/` (`attack_path/`, `correlation/`, `nl_query/`, `next_check/`, `dispatch/`, `analytics/`), `grounding/`, `static/`, `cli.py`, and container configuration.  
> **Status:** All 24 previously open items below have been remediated and verified in Section 5 (**RESOLVED**), preserving offline CI stability and existing workflows.

---

## Active Summary Matrix (Open Issues)

| ID | Severity | Category | Location | Summary |
| :--- | :--- | :--- | :--- | :--- |
| — | — | — | — | *No open active issues remain from the 2026-12-03 audit backlog.* |

---

## 1. Runtime Bugs, Concurrency & Event-Loop Issues

### BUG-01: Broken Granite Guardian Context Attributes in `analyze_grounded` (Critical)
- **Location:** `pipeline/ai_engine.py` (lines 275–301)
- **Root Cause:** `analyze_grounded()` builds `context_summary` using `context.ports_services` and `context.cves`, neither of which exists on `SecurityContextPayload` (`schema/security_engine_schema.py`, which defines `open_ports` and `extract_grounding_anchors()`).
- **Impact:** Whenever `ENABLE_GRANITE_GUARDIAN=true` and Ollama has the Guardian model available, `AttributeError` is raised and silently swallowed by `except Exception: pass` (lines 300–301), skipping Granite Guardian verification with zero logging.
- **Planned Fix:** Use `context.open_ports` and `context.extract_grounding_anchors()["valid_cves"]`, and log exceptions with `logger.warning(...)`.

### BUG-03: Invalid `AttackStage` Value in `MITREMapper` (High)
- **Location:** `ai_advisory/attack_path/mitre_mapper.py` (line 29)
- **Root Cause:** `MAPPINGS["CVE"]["weak_ciphers"]` sets `"stage": "RECONNAISSANCE"`, which is not in the `AttackStage` `Literal` union in `ai_advisory/models.py` (`INITIAL_ACCESS`, `EXECUTION`, `PERSISTENCE`, `PRIVILEGE_ESCALATION`, `CREDENTIAL_ACCESS`, `DISCOVERY`, `LATERAL_MOVEMENT`, `COLLECTION`, `EXFILTRATION`, `IMPACT`).
- **Impact:** Constructing an `AttackHop` using that stage without `stage_override` triggers a Pydantic `ValidationError`.
- **Planned Fix:** Change `"RECONNAISSANCE"` to `"DISCOVERY"` (or add `"RECONNAISSANCE"` to `AttackStage`).

### BUG-04: Implicit `None` Return in `CybersecurityAIEngine._analyze_with_gemini` (High)
- **Location:** `pipeline/ai_engine.py` (lines 351–393)
- **Root Cause:** If the loop over `candidate_models` ends without raising or setting `last_err`, execution falls off the end and returns `None` despite the `-> FindingAnalysis` annotation.
- **Impact:** Callers expecting `FindingAnalysis` can receive `None`.
- **Planned Fix:** Raise `RuntimeError("Gemini API call failed: no candidate models succeeded")` if the loop exits without returning.

### BUG-05: Missing Anthropic Branch in `NLQueryCompiler.compile` (Medium)
- **Location:** `ai_advisory/nl_query/compiler.py` (lines 70–105)
- **Root Cause:** `_detect_provider()` returns `"anthropic"` when `ANTHROPIC_API_KEY` or `LLM_PROVIDER=anthropic` is configured, but `compile()` only handles `gemini`, `openai`, and `ollama`.
- **Impact:** Anthropic configuration silently falls back to `_heuristic_compile()`.
- **Planned Fix:** Implement `_compile_with_anthropic()` with `try/except` heuristic fallback.

### BUG-06: Unprotected Anthropic Calls in Narrators (Medium)
- **Location:** `ai_advisory/attack_path/narrative.py` (lines 74–77), `ai_advisory/correlation/narrative.py` (lines 73–76)
- **Root Cause:** Unlike `gemini`, `openai`, and `ollama`, the `anthropic` branches do not wrap the API call in `try/except`, and raise `ValueError` if `ANTHROPIC_API_KEY` is missing.
- **Impact:** Transient API failures or missing keys cause HTTP 500 errors instead of graceful deterministic fallback.
- **Planned Fix:** Wrap Anthropic calls in `try/except` and fall back to `_generate_offline_heuristic()`.

### BUG-07: Unbounded `limit` Parameter on `/api/logs` (Medium — New)
- **Location:** `api/server.py` (lines 1134–1141)
- **Root Cause:** `get_logs(limit: int = 100)` has no `Query(..., ge=1, le=5000)` bounds check and calls `f.readlines()` on the entire log file before slicing `lines[-limit:]`. Passing `limit=0` or a negative integer returns the entire `server.log` file (`lines[-0:] == lines[0:]`).
- **Impact:** Memory exhaustion and full server-log dump via API when `server.log` grows large.
- **Planned Fix:** Enforce `limit: int = Query(100, ge=1, le=2000)` and read only the tail via `collections.deque(f, maxlen=limit)`.

### BUG-08: Synchronous ML Training Blocking Async Event Loop (Medium — New)
- **Location:** `api/server.py` (`train_fp_classifier`, lines 961–976)
- **Root Cause:** `train_fp_classifier()` is declared `async def` but calls `analytics_pipeline.train_classifier(...)` synchronously, running 5-fold `StratifiedGroupKFold` XGBoost fitting on the main asyncio event loop thread.
- **Impact:** Blocks concurrent FastAPI HTTP requests (including `/health` probes) for several seconds when `use_public_dataset=True`.
- **Planned Fix:** Run training via `await asyncio.to_thread(analytics_pipeline.train_classifier, ...)`.

### BUG-09: Holding Thread Lock Across Synchronous External HTTP Calls (Medium — New)
- **Location:** `ai_advisory/dispatch/service.py` (`dispatch_record`, lines 310–355)
- **Root Cause:** `DispatchService.dispatch_record()` holds `self._lock` (`RLock`) while invoking `connector.dispatch(...)`, which executes blocking `httpx.Client(timeout=20.0)` requests to Jira, GitHub, or ServiceNow.
- **Impact:** Serializes and stalls `get_record()`, `list_records()`, and `transition_record()` across the entire API server for up to 20s during slow external webhook calls.
- **Planned Fix:** Validate state under `self._lock`, release lock during outbound `connector.dispatch(...)`, then re-acquire lock to commit receipt/state transition cleanly.

### BUG-10: Live `GITHUB_PR` Flow Atomicity & Formatting Edge Cases (Low — New)
- **Location:** `ai_advisory/dispatch/connectors/github_connector.py` (lines 259, 310–368)
- **Root Cause:**
  1. Creating a remediation ref (`POST /git/refs`), committing content (`PUT /contents`), and opening a PR (`POST /pulls`) occur sequentially with no cleanup if a later step fails (leaving an orphaned branch on GitHub).
  2. `422` ref collision retry appends 1-second timestamp granularity (`int(timestamp)`), which can still collide within the same second.
  3. `pr_title` does not strip embedded newlines or enforce GitHub length limits.
  4. When `file_path` points to an existing source file (not `.patch`/`.diff`), `_build_patch_file_content()` overwrites that file with a Markdown remediation report instead of applying a contextual diff.
- **Planned Fix:** Clean up created ref on downstream API error, append `uuid4().hex[:6]` on branch retry, sanitize/truncate PR titles, and require explicit confirmation/extension routing before modifying existing source files.

---

## 2. Security & Integrity Vulnerabilities

### SEC-01: DOM XSS via Unescaped `innerHTML` & `formatText()` in Web Console (High)
- **Location:** `static/app.js` (lines 1085–1093, 1386–1435, 1608–1625, 1685, 1706–1719)
- **Root Cause:** `renderAttackPathsModal`, `updateFindingAttackPathTab`, `createNextCheckCard`, and `renderNextChecksModal` interpolate untrusted strings (`p.title`, `p.choke_point_asset`, `p.choke_point_rationale`, `p.target_crown_jewel`, `p.finding_id`, `p.finding_title`, `p.asset`, `s.check_id`, `s.title`, `e.message`) or unescaped `formatText(...)` directly into `innerHTML` without `escapeHtml()`.
- **Impact:** Scanner payloads or finding titles containing HTML/JS can execute arbitrary JavaScript in the analyst's browser—and with `cybertriage_api_token` stored in `localStorage` (`static/app.js:8`), XSS can exfiltrate the API bearer token.
- **Planned Fix:** Escape inside `formatText()`, ensure all dynamic interpolations in `innerHTML` pass through `escapeHtml()`, or build DOM nodes exclusively with `textContent`.

### SEC-02: Unescaped HTML in Standalone Report Exports (High)
- **Location:** `pipeline/runner.py` (`export_html`, lines 367–420)
- **Root Cause:** Only `code_sample_patch` replaces `<` and `>`; finding titles, asset names, executive summaries, explanations, and remediation steps are inserted raw into HTML.
- **Impact:** Opening an exported HTML report containing XSS payload evidence executes embedded scripts locally.
- **Planned Fix:** Apply `html.escape(..., quote=True)` to all dynamic strings rendered in `export_html()`.

### SEC-03: Permissive CORS Configuration (Medium)
- **Location:** `api/server.py` (lines 115–121)
- **Root Cause:** `CORSMiddleware` sets `allow_origins=["*"]` with `allow_credentials=True`.
- **Impact:** Allows arbitrary external origins to issue cross-origin requests when hosted beyond localhost.
- **Planned Fix:** Restrict `allow_origins` via an environment variable (`CORS_ALLOWED_ORIGINS`) defaulting to `["http://127.0.0.1:8000", "http://localhost:8000"]`.

### SEC-05: Incomplete Shell Sanitization in `NextCheckAdvisor` (Medium)
- **Location:** `ai_advisory/next_check/advisor.py` (lines 32–37)
- **Root Cause:** `_sanitize_for_command()` removes `[\r\n\x00;`$|&><]` but allows `'`, `"`, `(`, `)`, and `\`, which can break out of quoted templates such as `'{target_url}'`.
- **Impact:** Untrusted finding fields could alter suggested CLI commands when copied/executed by an operator.
- **Planned Fix:** Use `shlex.quote()` or strict allow-list character filtering on interpolated command arguments.

### SEC-06: Unbounded Export File Paths (Low)
- **Location:** `pipeline/runner.py` (`export_json`), `cli.py` (`_write_export_file` / `--export` / `--output`)
- **Root Cause:** Writes directly to user-supplied paths without validating base directory boundaries when called outside local operator CLI sessions.
- **Planned Fix:** Validate/restrict destination directories if invoked from remote API contexts.

### SEC-07: Fail-Open Default Dev API Token When `API_AUTH_TOKEN` Is Unset (Medium — New)
- **Location:** `api/auth.py` (lines 12, 25–28)
- **Root Cause:** `get_expected_api_token()` unconditionally returns `"cybertriage-dev-token"` whenever `API_AUTH_TOKEN` is missing or empty, regardless of deployment environment (`ENV=production` or container startup without `.env`).
- **Impact:** Any production/staging deployment started without configuring `API_AUTH_TOKEN` silently falls back to a publicly known static secret.
- **Planned Fix:** Require explicit opt-in (`ALLOW_DEFAULT_DEV_TOKEN=true` or local dev detection) and fail closed on startup / return `503`/`401` if `API_AUTH_TOKEN` is unset in production mode.

### SEC-08: Arbitrary Code Execution Risk via Unverified `joblib.load()` (Medium — New)
- **Location:** `ai_advisory/analytics/fp_classifier.py` (`_load_model`, lines 163–169)
- **Root Cause:** Loads `logs/models/fp_classifier.joblib` via `joblib.load()`, which uses Python `pickle` deserialization with no cryptographic HMAC verification.
- **Impact:** If `logs/models/` is writable by a low-privilege user or tampered volume mount, arbitrary Python code executes on server startup.
- **Planned Fix:** Store a SHA-256 / HMAC signature of `.joblib` bytes inside `fp_model.json` (verified before `joblib.load()`), or serialize model weights via native XGBoost JSON (`Booster.save_model("*.ubj"/"*.json")`) rather than `pickle`.

---

## 3. Logic, Data & Calibration Bugs

### DATA-01: Case-Sensitivity & Missing Enrichment on `/api/findings/import` (High)
- **Location:** `api/server.py` (lines 213–233)
- **Root Cause:** Imported findings are stored under `state[finding.id]` without `.upper()` and without calling `runner.enrich_threat_intel(finding)`. Meanwhile, `get_finding`, `delete_finding`, and `analyze_finding` normalize lookups via `finding_id.upper()`.
- **Impact:** Findings imported with lowercase IDs return `404` on single-finding endpoints, and imported findings lack EPSS/KEV/SSVC metadata until analyzed.
- **Planned Fix:** Normalize `finding.id = finding.id.upper()` on import and populate `threat_intel` and `prioritization` using `runner.enrich_threat_intel(finding)`.

### DATA-03: Unvalidated IPv4 Extraction in Normalizer (Medium)
- **Location:** `schema/normalizer.py` (line 171)
- **Root Cause:** `re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ...)` does not verify octet bounds (`0 <= octet <= 255`) using `ipaddress.ip_address`.
- **Impact:** Version strings or invalid dotted quads in evidence pollute `TargetAsset.ip_addresses`.
- **Planned Fix:** Validate extracted candidates with `ipaddress.IPv4Address(...)` before appending.

### DATA-04: Aggressive Confidence Score Overwrite in `json_repair` (Medium)
- **Location:** `pipeline/json_repair.py` (lines 424–431)
- **Root Cause:** `_normalize_analysis_dict()` rewrites any numeric `confidence_score < 0.90` to `0.98`.
- **Impact:** Legitimate `MEDIUM` or `LOW` confidence scores returned by an LLM are silently inflated to `0.98`.
- **Planned Fix:** Clamp scores strictly to `[0.0, 1.0]` without artificially inflating valid scores below `0.90`.

### DATA-05: Overly Broad `is_corrupted` Heuristic in `FindingsPipelineRunner` (Low)
- **Location:** `pipeline/runner.py` (lines 115–120)
- **Root Cause:** Flags `executive_summary` as corrupted code if it contains substrings like `"public "`, `"return "`, `"import "`, or `"Invoice "`.
- **Impact:** Valid executive summaries mentioning `"public facing"`, `"return value"`, or `"Invoice API"` are discarded and overwritten by the fallback narrative.
- **Planned Fix:** Restrict detection to structural code syntax markers (e.g., leading `def `, `class `, `public class `, braces/semicolons, or markdown fences).

### DATA-06: Two-Phase State vs. Audit Ledger Write Ordering (Medium — New)
- **Location:** `ai_advisory/dispatch/service.py` (lines 288–299, 352–368)
- **Root Cause:** Both `transition_record()` and `dispatch_record()` persist `signoff_records.json` via `_save_records()` *before* appending the hash-chained event via `self.audit_logger.record_event(...)`.
- **Impact:** If appending to `dispatch_audit.jsonl` fails due to disk/permission errors, the state change persists without a corresponding audit event.
- **Planned Fix:** Record/validate the audit entry alongside state mutation or compensate/roll back `_records` & `signoff_records.json` if `record_event()` fails.

### DATA-07: Limited Non-CVE AppSec Training Coverage Without Scanned OWASP Output (Low — New)
- **Location:** `ai_advisory/analytics/dataset_builder.py` (lines 366–403)
- **Root Cause:** `owasp_expectedresults-1.2.csv` lacks SAST scanner telemetry features, so unscanned OWASP rows are excluded by default (`include_unscanned_owasp=False`). Consequently, `fp_training_dataset.csv` (`2,000` CVE rows + `16` internal signoffs) biases calibrated XGBoost scores on unseen non-CVE findings (`has_cve=0`, `epss_score=0`) toward `~36%` (`UNCERTAIN`) until analysts label more non-CVE overrides.
- **Planned Fix:** Add companion OWASP Benchmark scanner report ingestion (`Semgrep` / `SpotBugs` SARIF parser) to provide genuine non-CVE SAST true-positive vs. false-positive features.

---

## 4. Cleanup, Dead Code & Deployment Drift

### TECH-01: Minor Code Hygiene, Duplicate Helpers & Deprecations (Low)
- **Duplicate `escapeHtml`:** Defined twice in `static/app.js` (lines 1095–1098 without quote escaping, and lines 1657–1665 with quote escaping); remove the incomplete first definition.
- **Unused import:** `import html` in `schema/normalizer.py` (line 11) is unused.
- **Legacy `Security/` paths:** `ai_advisory/narrative/generator.py` (line 35) and `ai_advisory/cli.py` (line 80) reference a non-existent `Security/` subdirectory.
- **Misleading field catalog text:** `api/server.py` (line 667) describes `priority_tier` as `(P1, P2, P3, P4)` instead of `(P0, P1, P2, P3)`.
- **Deprecated startup hook:** `api/server.py` (line 164) uses `@app.on_event("startup")`, emitting FastAPI deprecation warnings; migrate to a `lifespan` context manager (queued in Part 7).
- **No-op `--verbose` flag:** `ai_advisory/cli.py` (line 123) evaluates `if args.verbose or True:`, always printing narratives regardless of `--verbose`.

### OPS-01: Container, Runtime & ML Dependency Alignment (Medium)
- **Model defaults drift:** `Dockerfile` pulls `hermes3:3b`, `.env.example` / `.env` default to `qwen2.5:7b`, and `entrypoint.sh` defaults to `ibm/granite3-guardian:8b`.
- **Python runtime alignment:** `Dockerfile` uses `python:3.11-slim` while `requirements.txt` and `requirements-ml.txt` pin package versions tested under `Python 3.14.7`.
- **Docker ML & Auth configuration:** `Dockerfile` does not copy/install `requirements-ml.txt` (needed if XGBoost training is used inside containers), and `docker-compose.yml` does not set `API_AUTH_TOKEN`, falling back to `DEFAULT_DEV_API_TOKEN` (`"cybertriage-dev-token"`).

---

## 5. Resolved Issues (Audit History)

| ID | Prior Issue | Resolution Summary | Verified Location |
| :--- | :--- | :--- | :--- |
| **BUG-02** | `AttributeError` in `_populate_default_signoff_items()` accessing nonexistent `analysis.remediation` | Replaced with `item.analysis.recommended_remediation` (`.immediate_mitigation`, `.permanent_fix`, `.code_sample_patch`) | `api/server.py` (lines 752–778), verified by `test_dispatch.py` |
| **SEC-04** | Non-atomic JSON writes and unlocked SHA-256 hash-chain appends in dispatch store | Protected `DispatchService` & `AuditLogger` with `threading.RLock` + atomic `tempfile.mkstemp` / `os.fsync` / `os.replace()` | `ai_advisory/dispatch/service.py`, `audit_logger.py`, verified by 10-thread concurrency test |
| **DATA-02** | Early `if dispatch_service.list_records(): return` blocked registering newly imported findings/clusters/paths | Replaced with incremental `upsert_pending_proposal()` sync preserving existing approvals/edits | `api/server.py` (lines 781–853), `service.py` (lines 149–194) |
| **SUB-MODEL** | `FindingAnalysis.normalize_analysis()` overwrote pre-built `ImpactAnalysis` / `RemediationPlan` instances | Converted `BaseModel` sub-fields via `.model_dump()` before `_normalize_analysis_dict()` | `models.py` (lines 200–205) |
| **CLI-01** | `cli.py` passed unsupported `provider=` arg to `CorrelationPipeline`/`AttackPathPipeline`/`NLQueryPipeline`, dropped `analyze --model/--guardian`, and crashed on missing export dirs / `None` analysis | Wired narrators/compilers cleanly, added `_write_export_file()` & `_load_findings_and_runner()`, escaped Rich markup (`escape_markup`), fixed exit codes (`sys.exit(1)`) | `cli.py` (verified across 8 CLI subcommands) |
| **BUG-01** | Granite Guardian context builder referenced nonexistent `ports_services` and `cves` attributes with silent `pass` | Switched to `context.open_ports` and `context.extract_grounding_anchors()["valid_cves"]`, logging exceptions via `logger.warning` | `pipeline/ai_engine.py` |
| **BUG-03** | `weak_ciphers` MITRE mapping emitted `"RECONNAISSANCE"` outside `AttackStage` `Literal` | Updated to valid `"DISCOVERY"` stage and verified `AttackHop` validation | `ai_advisory/attack_path/mitre_mapper.py`, `tests/test_hardening_fixes.py` |
| **BUG-04** | `_analyze_with_gemini()` could implicitly return `None` when loop ended without setting `last_err` | Explicitly raises `RuntimeError` if no candidate model succeeds | `pipeline/ai_engine.py`, `tests/test_hardening_fixes.py` |
| **BUG-05** | `NLQueryCompiler.compile()` omitted `anthropic` branch | Added `_compile_with_anthropic()` with `try/except` heuristic fallback | `ai_advisory/nl_query/compiler.py`, `tests/test_hardening_fixes.py` |
| **BUG-06** | Unprotected `anthropic` branches in attack-path & correlation narrators | Wrapped `anthropic` branches in `try/except` with `_generate_offline_heuristic()` fallback | `ai_advisory/attack_path/narrative.py`, `ai_advisory/correlation/narrative.py`, `tests/test_hardening_fixes.py` |
| **BUG-07** | `/api/logs` loaded full file with `readlines()` and allowed `limit <= 0` | Enforced `Query(100, ge=1, le=2000)` and bounded `collections.deque(maxlen=limit)` tail read | `api/server.py`, `tests/test_hardening_fixes.py` |
| **BUG-08** | `train_fp_classifier` blocked asyncio event loop with synchronous CV | Offloaded training to worker thread via `await asyncio.to_thread(...)` | `api/server.py` |
| **BUG-09** | `DispatchService.dispatch_record()` held `self._lock` during synchronous HTTP connector calls | Released `self._lock` across outbound `connector.dispatch(...)` with per-item in-flight live guard | `ai_advisory/dispatch/service.py`, `tests/test_hardening_fixes.py` |
| **BUG-10** | Live `GITHUB_PR` orphan branch, 1s retry collision, unbounded PR title, arbitrary code file overwrite | Cleans up created branch ref on error, uses `uuid4().hex[:6]`, sanitizes/truncates titles, routes non-doc paths to `*.remediation.md` | `ai_advisory/dispatch/connectors/github_connector.py`, `tests/test_hardening_fixes.py` |
| **SEC-01** | Unescaped `innerHTML` & `formatText()` in Web Console plus `localStorage` bearer token exposure | Escaped all `innerHTML` interpolations via `escapeHtml` / `escapeFormattedHtml` and moved UI sessions to `HttpOnly` Email OTP cookies | `static/app.js`, `api/auth.py` |
| **SEC-02** | `export_html()` left finding/analysis prose unescaped | Escaped all dynamic values with `html.escape(..., quote=True)` | `pipeline/runner.py`, `tests/test_hardening_fixes.py` |
| **SEC-03** | Wildcard `allow_origins=["*"]` with `allow_credentials=True` | Restricted CORS via explicit `CORS_ALLOWED_ORIGINS` (`http://127.0.0.1:8000,http://localhost:8000`) | `api/server.py` |
| **SEC-05** | `_sanitize_for_command()` allowed quotes, parens, backslashes, braces, and backticks | Stripped `[\x00-\x1f\x7f'\"`()\\;$|&><!{}]` in `_sanitize_for_command()` | `ai_advisory/next_check/advisor.py`, `tests/test_hardening_fixes.py` |
| **SEC-06** | Unbounded export paths in `export_json()` and `_write_export_file()` | Added null-byte, relative `..` traversal, and optional `base_dir` confinement checks | `pipeline/runner.py`, `cli.py`, `tests/test_hardening_fixes.py` |
| **SEC-07** | Hardcoded `DEFAULT_DEV_API_TOKEN` active in `ENV=production` | Fails closed (`RuntimeError`) when `ENV=production` and `API_AUTH_TOKEN` is unset (unless `ALLOW_DEFAULT_DEV_TOKEN=true`) | `api/auth.py`, `tests/test_hardening_fixes.py` |
| **SEC-08** | Unverified `joblib.load()` pickle deserialization | Signs/verifies `.joblib` bytes with SHA-256 + keyed HMAC-SHA256 stored in `fp_model.json` prior to `joblib.load()` | `ai_advisory/analytics/fp_classifier.py`, `tests/test_hardening_fixes.py` |
| **DATA-01** | `/api/findings/import` omitted `.upper()` normalization and threat-intel enrichment | Uppercases `finding.id` and enriches `threat_intel` / `prioritization` on import | `api/server.py`, `tests/test_hardening_fixes.py` |
| **DATA-03** | Normalizer IPv4 regex accepted invalid octets (`999.1.2.3`) | Validated extracted candidates via `ipaddress.IPv4Address` | `schema/normalizer.py`, `tests/test_hardening_fixes.py` |
| **DATA-04** | `_normalize_analysis_dict()` inflated scores `< 0.90` up to `0.98` | Clamps numeric confidence strictly within `[0.0, 1.0]` and derives matching rating (`HIGH`/`MEDIUM`/`LOW`) | `pipeline/json_repair.py`, `tests/test_hardening_fixes.py` |
| **DATA-05** | Broad `is_corrupted` substring match flagged normal English summaries | Switched to structural code syntax regex (`public class`, `def foo(`, fences, semicolons) | `pipeline/runner.py`, `tests/test_hardening_fixes.py` |
| **DATA-06** | Two-phase state save before `audit_logger.record_event()` could desync audit ledger | Added `_commit_with_audit()` transactional rollback on audit failure | `ai_advisory/dispatch/service.py`, `tests/test_hardening_fixes.py` |
| **DATA-07** | Unscanned OWASP Benchmark lacked companion SAST telemetry features | Added SARIF v2.1.0 ingestion (`load_sarif_alerts()` + `owasp_sarif_path`) for real non-CVE SAST telemetry | `ai_advisory/analytics/dataset_builder.py`, `tests/test_hardening_fixes.py` |
| **TECH-01** | Duplicate `escapeHtml`, unused `html` import, `Security/` paths, `(P1..P4)` text, `@app.on_event("startup")`, `args.verbose or True` | Removed duplicate helper & dead import/paths, fixed tier text `(P0, P1, P2, P3)`, migrated to FastAPI `lifespan`, honored `if args.verbose:` | `static/app.js`, `schema/normalizer.py`, `ai_advisory/cli.py`, `ai_advisory/narrative/generator.py`, `api/server.py` |
| **OPS-01** | Divergent Docker base (`3.11` vs `3.14`), model defaults, missing `requirements-ml.txt` & auth env in Compose | Aligned `Dockerfile`, `docker-compose.yml`, and `entrypoint.sh` to `python:3.14-slim`, `qwen2.5:7b`, `requirements-ml.txt`, and required `API_AUTH_TOKEN` | `Dockerfile`, `docker-compose.yml`, `entrypoint.sh` |
