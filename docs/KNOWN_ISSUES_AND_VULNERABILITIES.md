# Known Issues, Bugs & Security Vulnerabilities Backlog

> **Status:** Deferred (To be addressed after project completion)  
> **Date Recorded:** 2026-11-26  
> **Scope:** Full-stack audit of `pipeline/`, `schema/`, `api/`, `ai_advisory/`, `grounding/`, `static/`, and container configuration.

---

## Summary Matrix

| ID | Severity | Category | Location | Summary |
| :--- | :--- | :--- | :--- | :--- |
| **BUG-01** | Critical | Runtime Crash | `pipeline/ai_engine.py` | Granite Guardian check references nonexistent `SecurityContextPayload` attributes |
| **BUG-02** | Critical | Runtime Crash | `api/server.py` | `_populate_default_signoff_items()` accesses nonexistent `analysis.remediation` |
| **BUG-03** | High | Schema Validation | `ai_advisory/attack_path/mitre_mapper.py` | Returns `"RECONNAISSANCE"` stage not allowed by `AttackStage` Literal |
| **BUG-04** | High | Control Flow | `pipeline/ai_engine.py` | `_analyze_with_gemini()` can implicitly return `None` |
| **BUG-05** | Medium | Missing Provider | `ai_advisory/nl_query/compiler.py` | `compile()` omits `anthropic` branch despite `_detect_provider()` returning it |
| **BUG-06** | Medium | Error Handling | `ai_advisory/attack_path/narrative.py`, `ai_advisory/correlation/narrative.py` | Anthropic branches lack `try/except` fallback to heuristics |
| **SEC-01** | High | Stored/Reflected XSS | `static/app.js` | Unescaped telemetry fields interpolated into `innerHTML` |
| **SEC-02** | High | Stored/Reflected XSS | `pipeline/runner.py` | `export_html()` leaves finding/analysis prose unescaped |
| **SEC-03** | Medium | CORS Misconfiguration | `api/server.py` | `allow_origins=["*"]` combined with `allow_credentials=True` |
| **SEC-04** | Medium | Concurrency / Integrity | `ai_advisory/dispatch/service.py`, `ai_advisory/dispatch/audit_logger.py` | Non-atomic writes & unlocked append can corrupt JSON / SHA-256 hash chain |
| **SEC-05** | Medium | Command Template Injection | `ai_advisory/next_check/advisor.py` | `_sanitize_for_command()` does not strip quotes, parentheses, or backslashes |
| **SEC-06** | Low | Path Handling | `pipeline/runner.py`, `cli.py` | `export_json()` and CLI `--export` accept unbounded filesystem paths |
| **DATA-01** | High | State / Lookup Bug | `api/server.py` | `/api/findings/import` omits `.upper()` ID normalization and threat-intel enrichment |
| **DATA-02** | Medium | Stale State | `api/server.py` | `_populate_default_signoff_items()` skips seeding if any signoff record exists on disk |
| **DATA-03** | Medium | Grounding Accuracy | `schema/normalizer.py` | IPv4 regex extracts invalid octets/version strings into `ip_addresses` |
| **DATA-04** | Medium | Confidence Calibration | `pipeline/json_repair.py` | `_normalize_analysis_dict()` clamps any `confidence_score < 0.90` up to `0.98` |
| **DATA-05** | Low | False-Positive Fallback | `pipeline/runner.py` | `is_corrupted` check triggers on normal English words (`public `, `return `, `Invoice `) |
| **TECH-01** | Low | Dead / Duplicate Code | `static/app.js`, `schema/normalizer.py`, `ai_advisory/cli.py`, `api/server.py` | Duplicate `escapeHtml`, unused `html` import, legacy `Security/` paths, deprecated `@app.on_event` |
| **OPS-01** | Medium | Container / Config Drift | `Dockerfile`, `docker-compose.yml`, `entrypoint.sh`, `.env.example` | Divergent default models, Python 3.11 vs 3.14 pins, missing `API_AUTH_TOKEN` in Compose |

---

## 1. Critical & High Runtime Bugs

### BUG-01: Broken Granite Guardian Context Attributes in `analyze_grounded`
- **Location:** `pipeline/ai_engine.py` (lines 273–300)
- **Root Cause:** `analyze_grounded()` builds `context_summary` using `context.ports_services` and `context.cves`, neither of which exists on `SecurityContextPayload` (`schema/security_engine_schema.py`, lines 102–134, which defines `open_ports` and `findings` / `extract_grounding_anchors()`).
- **Impact:** Whenever `ENABLE_GRANITE_GUARDIAN=true` and Ollama has the Guardian model available, `AttributeError` is raised and silently swallowed by `except Exception: pass` (line 299), skipping Granite Guardian verification without any log entry.
- **Planned Fix:** Use `context.open_ports` and `context.extract_grounding_anchors()["valid_cves"]`, and log exceptions with `logger.warning(...)` instead of swallowing them silently.

### BUG-02: `AttributeError` in `_populate_default_signoff_items`
- **Location:** `api/server.py` (lines 761–766)
- **Root Cause:** Checks `if item.analysis and item.analysis.remediation:` and reads `.short_term`, `.long_term`, and `.code_snippet`. On `FindingAnalysis` (`models.py`), the field is `recommended_remediation: RemediationPlan` with `.immediate_mitigation`, `.permanent_fix`, and `.code_sample_patch`.
- **Impact:** Calling any `/api/advisory/signoff/*` endpoint when `dispatch_service` is empty and at least one finding has been analyzed raises `AttributeError`.
- **Planned Fix:** Replace with `item.analysis.recommended_remediation` and map `immediate_mitigation`, `permanent_fix`, and `code_sample_patch`.

### BUG-03: Invalid `AttackStage` Value in `MITREMapper`
- **Location:** `ai_advisory/attack_path/mitre_mapper.py` (line 29)
- **Root Cause:** `MAPPINGS["CVE"]["weak_ciphers"]` sets `"stage": "RECONNAISSANCE"`, which is not in the `AttackStage` `Literal` union in `ai_advisory/models.py` (lines 279–290: `INITIAL_ACCESS`, `EXECUTION`, `PERSISTENCE`, `PRIVILEGE_ESCALATION`, `CREDENTIAL_ACCESS`, `DISCOVERY`, `LATERAL_MOVEMENT`, `COLLECTION`, `EXFILTRATION`, `IMPACT`).
- **Impact:** Constructing an `AttackHop` using that stage without `stage_override` triggers a Pydantic `ValidationError`.
- **Planned Fix:** Change `"RECONNAISSANCE"` to `"DISCOVERY"` (or add `"RECONNAISSANCE"` to `AttackStage`).

### BUG-04: Implicit `None` Return in `CybersecurityAIEngine._analyze_with_gemini`
- **Location:** `pipeline/ai_engine.py` (lines 351–393)
- **Root Cause:** If the loop over `candidate_models` ends without raising or setting `last_err`, execution falls off the end and returns `None` despite the `-> FindingAnalysis` annotation.
- **Impact:** Callers expecting `FindingAnalysis` can receive `None`.
- **Planned Fix:** Raise `RuntimeError("Gemini API call failed: no candidate models succeeded")` if the loop exits without returning.

### BUG-05: Missing Anthropic Branch in `NLQueryCompiler.compile`
- **Location:** `ai_advisory/nl_query/compiler.py` (lines 58–105)
- **Root Cause:** `_detect_provider()` returns `"anthropic"` when `ANTHROPIC_API_KEY` or `LLM_PROVIDER=anthropic` is configured, but `compile()` only implements branches for `gemini`, `openai`, and `ollama`.
- **Impact:** Anthropic configuration silently falls back to `_heuristic_compile()`.
- **Planned Fix:** Implement `_compile_with_anthropic()` with `try/except` heuristic fallback.

### BUG-06: Unprotected Anthropic Calls in Narrators
- **Location:** `ai_advisory/attack_path/narrative.py` (lines 74–77), `ai_advisory/correlation/narrative.py` (lines 73–76)
- **Root Cause:** Unlike `gemini`, `openai`, and `ollama`, the `anthropic` branches do not wrap the API call in `try/except`, and raise `ValueError` immediately if `ANTHROPIC_API_KEY` is missing.
- **Impact:** Transient API failures or missing keys cause HTTP 500 errors instead of graceful deterministic fallback.
- **Planned Fix:** Wrap Anthropic calls in `try/except` and fall back to `_generate_offline_heuristic()`.

---

## 2. Security & Integrity Vulnerabilities

### SEC-01: DOM XSS via Unescaped `innerHTML` in Web Console
- **Location:** `static/app.js` (lines 1386–1435, 1608–1719)
- **Root Cause:** `renderAttackPathsModal`, `updateFindingAttackPathTab`, `createNextCheckCard`, and `renderNextChecksModal` interpolate untrusted strings (`p.title`, `p.choke_point_asset`, `p.choke_point_rationale`, `p.target_crown_jewel`, `p.narrative.executive_scenario`, `s.check_id`, `s.title`, `s.rationale`, `s.expected_positive_indicator`, `p.finding_title`) directly into `innerHTML` without `escapeHtml()`.
- **Impact:** Scanner payloads or finding titles containing HTML/JS (e.g., XSS test findings) can execute arbitrary JavaScript in the analyst's browser.
- **Planned Fix:** Escape all interpolated values with `escapeHtml()` or construct DOM nodes via `textContent`.

### SEC-02: Unescaped HTML in Standalone Report Exports
- **Location:** `pipeline/runner.py` (`export_html`, lines 367–420)
- **Root Cause:** Only `code_sample_patch` replaces `<` and `>`; finding titles, asset names, executive summaries, explanations, and remediation steps are inserted raw into HTML.
- **Impact:** Opening an exported HTML report containing XSS payload evidence can execute embedded scripts locally.
- **Planned Fix:** Apply `html.escape(..., quote=True)` to all dynamic strings rendered in `export_html()`.

### SEC-03: Permissive CORS Configuration
- **Location:** `api/server.py` (lines 106–112)
- **Root Cause:** `CORSMiddleware` sets `allow_origins=["*"]` with `allow_credentials=True`.
- **Impact:** Allows arbitrary external origins to issue credentialed/cross-origin requests when hosted beyond localhost.
- **Planned Fix:** Restrict `allow_origins` via an environment variable (e.g., `CORS_ALLOWED_ORIGINS`) defaulting to `["http://127.0.0.1:8000", "http://localhost:8000"]` and disable `allow_credentials` unless explicitly required.

### SEC-04: Non-Atomic Persistence & Hash-Chain Race Conditions
- **Location:** `ai_advisory/dispatch/service.py` (lines 72–80), `ai_advisory/dispatch/audit_logger.py` (lines 55–107)
- **Root Cause:** `_save_records()` writes directly to `signoff_records.json`, and `AuditLogger.record_event()` reads the last hash and appends without synchronization.
- **Impact:** Concurrent API requests can interleave reads/writes, truncating `signoff_records.json` or producing forked `previous_event_hash` values that fail `verify_integrity()`.
- **Planned Fix:** Protect writes with a `threading.Lock` (and file lock if multi-worker) and use atomic temp-file + `os.replace()` for `signoff_records.json`.

### SEC-05: Incomplete Shell Sanitization in `NextCheckAdvisor`
- **Location:** `ai_advisory/next_check/advisor.py` (lines 32–37)
- **Root Cause:** `_sanitize_for_command()` removes `[\r\n\x00;`$|&><]` but allows `'`, `"`, `(`, `)`, and `\`, which can break out of quoted templates such as `'{target_url}'`.
- **Impact:** Untrusted finding fields could alter suggested CLI commands when copied/executed by an operator.
- **Planned Fix:** Use `shlex.quote()` or strict allow-list character filtering on interpolated command arguments.

### SEC-06: Unbounded Export File Paths
- **Location:** `pipeline/runner.py` (`export_json`, lines 276–281), `cli.py` (`--export` / `--output`)
- **Root Cause:** Writes directly to user-supplied paths without checking base directory boundaries.
- **Planned Fix:** Validate or normalize export destinations when invoked from non-CLI contexts.

---

## 3. Logic, Data & Calibration Bugs

### DATA-01: Case-Sensitivity & Missing Enrichment on `/api/findings/import`
- **Location:** `api/server.py` (lines 214–216, 353)
- **Root Cause:** Imported findings are stored under `state[finding.id]` without `.upper()` and without calling `runner.enrich_threat_intel(finding)`. Meanwhile, `get_finding`, `delete_finding`, and `analyze_finding` normalize lookups via `finding_id.upper()`.
- **Impact:** Findings imported with lowercase IDs return `404` on single-finding endpoints, and imported findings lack EPSS/KEV/SSVC metadata until analyzed.
- **Planned Fix:** Normalize `finding.id = finding.id.upper()` on import and populate `threat_intel` and `prioritization` using `runner.enrich_threat_intel(finding)`.

### DATA-02: Stale Sign-Off Registry Prevents Seeding New Findings/Clusters/Paths
- **Location:** `api/server.py` (lines 755–756)
- **Root Cause:** `_populate_default_signoff_items()` returns early whenever `dispatch_service.list_records()` is non-empty (which loads persisted `logs/signoff_records.json` on startup).
- **Impact:** Newly imported findings, generated correlation clusters, and generated attack paths are never registered for sign-off if any prior sign-off record exists on disk.
- **Planned Fix:** Register missing IDs individually (`if not dispatch_service.get_record(item_id): ...`) instead of returning early when the registry is non-empty.

### DATA-03: Unvalidated IPv4 Extraction in Normalizer
- **Location:** `schema/normalizer.py` (line 171)
- **Root Cause:** `re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ...)` does not verify octet bounds (`0 <= octet <= 255`) using `ipaddress.ip_address`.
- **Impact:** Version strings or invalid dotted quads in evidence can pollute `TargetAsset.ip_addresses`.
- **Planned Fix:** Validate extracted candidates with `ipaddress.IPv4Address(...)` before appending.

### DATA-04: Aggressive Confidence Score Overwrite in `json_repair`
- **Location:** `pipeline/json_repair.py` (lines 424–426)
- **Root Cause:** `_normalize_analysis_dict()` rewrites any numeric `confidence_score < 0.90` to `0.98`.
- **Impact:** Legitimate `MEDIUM` or `LOW` confidence scores returned by an LLM (e.g., `0.45` on weak telemetry) are silently inflated to `0.98`.
- **Planned Fix:** Clamp scores strictly to `[0.0, 1.0]` without artificially inflating valid scores below `0.90`.

### DATA-05: Overly Broad `is_corrupted` Heuristic in `FindingsPipelineRunner`
- **Location:** `pipeline/runner.py` (lines 118–125)
- **Root Cause:** Flags `executive_summary` as corrupted code if it contains substrings like `"public "`, `"return "`, `"import "`, or `"Invoice "`.
- **Impact:** Valid executive summaries mentioning `"public facing"`, `"return value"`, or `"Invoice API"` are discarded and overwritten by the fallback narrative.
- **Planned Fix:** Restrict detection to actual code syntax markers (e.g., leading `def `, `class `, `public class `, braces/semicolons, or markdown fences) rather than common English words.

---

## 4. Cleanup, Dead Code & Deployment Drift

### TECH-01: Minor Code Hygiene & Legacy References
- **Duplicate `escapeHtml`:** Defined twice in `static/app.js` (lines 1095–1098 and 1657–1665); remove the incomplete first definition.
- **Unused import:** `import html` in `schema/normalizer.py` (line 11) is unused (and should instead be leveraged if HTML escaping is added).
- **Legacy `Security/` paths:** `ai_advisory/narrative/generator.py` (line 35) and `ai_advisory/cli.py` (line 80) reference a non-existent `Security/` subdirectory.
- **Misleading field catalog text:** `api/server.py` (line 661) describes `priority_tier` as `(P1, P2, P3, P4)` instead of `(P0, P1, P2, P3)`.
- **Deprecated startup hook:** `api/server.py` (line 155) uses `@app.on_event("startup")`, which emits FastAPI deprecation warnings; migrate to a `lifespan` context manager.
- **No-op `--verbose` flag:** `ai_advisory/cli.py` (line 123) evaluates `if args.verbose or True:`, always printing narratives regardless of `--verbose`.

### OPS-01: Container & Configuration Alignment
- **Model defaults drift:** `Dockerfile` pulls `hermes3:3b`, `.env.example` / `.env` default to `qwen2.5:7b`, and `entrypoint.sh` defaults to `ibm/granite3-guardian:8b`.
- **Python runtime alignment:** `Dockerfile` uses `python:3.11-slim` while `requirements.txt` pins package versions tested under Python 3.14 (`fastapi==0.141.1`, `uvicorn[standard]==0.52.4`, `pydantic==2.13.5`, `pytest==9.1.1`, `rich==15.0.0`). Verify Docker builds against `python:3.11-slim` or bump the base image to match CI.
- **Docker Compose auth secret:** `docker-compose.yml` does not set `API_AUTH_TOKEN`, causing containerized deployments to fall back to `DEFAULT_DEV_API_TOKEN` (`"cybertriage-dev-token"`).
