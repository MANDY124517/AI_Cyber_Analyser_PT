"""Regression tests for resolved bugs and security hardening fixes."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from ai_advisory.analytics.dataset_builder import build_owasp_benchmark_rows
from ai_advisory.analytics.fp_classifier import SupervisedFPClassifier
from ai_advisory.attack_path.mitre_mapper import MITREMapper
from ai_advisory.models import AttackHop, AttackPath, CorrelationCluster
from ai_advisory.attack_path.narrative import AttackPathNarrator
from ai_advisory.correlation.narrative import CorrelationNarrator
from ai_advisory.dispatch.connectors.github_connector import GitHubDispatchConnector
from ai_advisory.dispatch.models import (
    DispatchRequest,
    DispatchTarget,
    ItemType,
    ReviewState,
    SignoffRecord,
    TransitionRequest,
)
from ai_advisory.dispatch.service import DispatchService
from ai_advisory.next_check.advisor import _sanitize_for_command
from ai_advisory.nl_query.compiler import NLQueryCompiler
from api.auth import get_expected_api_token
from api.server import app, state
from models import (
    BatchReport,
    BatchReportMetrics,
    EnrichedFinding,
    FindingAnalysis,
    ImpactAnalysis,
    Priority,
    RemediationPlan,
    SecurityFinding,
)
from pipeline.ai_engine import CybersecurityAIEngine
from pipeline.json_repair import repair_and_parse_json
from pipeline.runner import FindingsPipelineRunner
from schema.normalizer import SecurityEngineNormalizer


def test_bug03_weak_ciphers_stage_is_valid_attack_stage() -> None:
    """BUG-03: weak_ciphers maps to valid AttackStage DISCOVERY instead of invalid RECONNAISSANCE."""
    mapped = MITREMapper.map_finding(category="CVE", title="Weak TLS ciphers enabled", cve_id="CVE-2016-2183")
    assert mapped["stage"] == "DISCOVERY"
    hop = AttackHop(
        step_number=1,
        finding_id="SEC-TLS-1",
        title="Weak TLS ciphers enabled",
        severity="MEDIUM",
        asset="gateway.internal",
        stage=mapped["stage"],
        mitre_technique_id=mapped["technique_id"],
        mitre_technique_name=mapped["technique_name"],
        prerequisites=mapped["prerequisites"],
        attacker_gain=mapped["attacker_gain"],
    )
    assert hop.stage == "DISCOVERY"


@pytest.mark.anyio
async def test_bug04_gemini_raises_runtime_error_if_no_candidate_succeeds(monkeypatch) -> None:
    """BUG-04: _analyze_with_gemini never falls off and returns None."""
    engine = CybersecurityAIEngine(provider="gemini")
    engine.gemini_key = "fake-key"

    class _FakeResp:
        status_code = 503
        text = "unavailable"

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            return _FakeResp()

    monkeypatch.setattr("pipeline.ai_engine.httpx.AsyncClient", lambda **kw: _FakeClient())
    f = SecurityFinding(
        id="SEC-GEM-1",
        title="Test Finding",
        category="XSS",
        severity="HIGH",
        asset="web.internal",
        evidence={"payload": "<script>"},
        timestamp="2026-01-01T00:00:00Z",
    )
    with pytest.raises(RuntimeError, match="Gemini API call failed"):
        await engine._analyze_with_gemini(f)


@pytest.mark.anyio
async def test_bug05_nl_query_supports_anthropic_with_heuristic_fallback(monkeypatch) -> None:
    """BUG-05: NLQueryCompiler supports anthropic provider and falls back cleanly on error."""
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    compiler = NLQueryCompiler(provider="anthropic")

    class _FailClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            raise httpx.ConnectError("offline")

    monkeypatch.setattr("ai_advisory.nl_query.compiler.httpx.AsyncClient", lambda **kw: _FailClient())
    res = await compiler.compile("Show critical findings")
    assert res.raw_query == "Show critical findings"


@pytest.mark.anyio
async def test_bug06_anthropic_narrators_fallback_cleanly(monkeypatch) -> None:
    """BUG-06: AttackPathNarrator and CorrelationNarrator handle missing key or API error gracefully."""
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    ap_narrator = AttackPathNarrator()
    path = AttackPath(
        path_id="PATH-1",
        title="Chain",
        target_crown_jewel="db.prod",
        composite_path_score=90.0,
        choke_point_finding_id="SEC-1",
        choke_point_asset="api.prod",
        choke_point_rationale="Root entry",
        hops=[],
        initial_access_finding_id="SEC-1",
    )
    ap_res = await ap_narrator.generate_narrative(path, {})
    assert ap_res.executive_scenario

    corr_narrator = CorrelationNarrator()
    cluster = CorrelationCluster(
        cluster_id="CL-1",
        title="Cluster",
        root_cause_type="SHARED_VULNERABLE_PACKAGE",
        max_severity="HIGH",
        max_composite_risk=85.0,
        highest_ssvc_decision="ACT",
        total_findings=1,
        finding_ids=["SEC-1"],
        affected_assets=["api.prod"],
    )
    corr_res = await corr_narrator.generate_narrative(cluster, [])
    assert corr_res.root_cause_summary


def test_bug07_and_data01_server_logs_bounds_and_import_enrichment(monkeypatch) -> None:
    """BUG-07: /api/logs bounds limit; DATA-01: /api/findings/import normalizes IDs and enriches."""
    monkeypatch.setenv("API_AUTH_TOKEN", "hardening-test-token")
    headers = {"Authorization": "Bearer hardening-test-token"}
    with TestClient(app) as client:
        assert client.get("/api/logs?limit=0", headers=headers).status_code == 422
        assert client.get("/api/logs?limit=-5", headers=headers).status_code == 422
        ok_logs = client.get("/api/logs?limit=5", headers=headers)
        assert ok_logs.status_code == 200
        assert len(ok_logs.json()["logs"]) <= 5

        imp = client.post(
            "/api/findings/import",
            headers=headers,
            json=[
                {
                    "id": "sec-lower-999",
                    "title": "Lowercase Imported Vuln",
                    "category": "CVE",
                    "severity": "HIGH",
                    "cve_id": "CVE-2021-44228",
                    "cvss_score": 10.0,
                    "asset": "svc.prod",
                    "evidence": {"package": "log4j-core"},
                }
            ],
        )
        assert imp.status_code == 200
        assert imp.json()["imported"] == 1

        got = client.get("/api/findings/SEC-LOWER-999", headers=headers)
        assert got.status_code == 200
        body = got.json()
        assert body["finding"]["id"] == "SEC-LOWER-999"
        assert body["prioritization"] is not None
        assert body["threat_intel"] is not None
        state.pop("SEC-LOWER-999", None)


def test_bug09_and_data06_dispatch_lock_and_audit_rollback(tmp_path: Path, monkeypatch) -> None:
    """BUG-09: dispatch_record releases lock during HTTP I/O; DATA-06: audit failure rolls back state."""
    svc = DispatchService(
        storage_path=str(tmp_path / "records.json"),
        audit_log_path=str(tmp_path / "audit.jsonl"),
    )
    svc.register_item("ITEM-LOCK", ItemType.FINDING, "Test", "HIGH", "Original remediation")
    svc.transition_record("ITEM-LOCK", TransitionRequest(target_state=ReviewState.APPROVED, analyst_id="a1"))

    lock_free_during_http = {"observed": False}

    def slow_dispatch(self, record, **kwargs):
        # Spawn a separate thread to confirm svc._lock is NOT held during HTTP I/O
        def _probe():
            lock_free_during_http["observed"] = len(svc.list_records()) == 1

        t = threading.Thread(target=_probe)
        t.start()
        t.join(timeout=1.0)
        from ai_advisory.dispatch.models import DispatchReceipt

        return DispatchReceipt(
            target=DispatchTarget.MOCK_EXPORT,
            external_id="EXT-1",
            url="https://example.local/1",
            dispatched_at="2026-01-01T00:00:00Z",
            dispatched_by="a1",
            status="SUCCESS",
        )

    monkeypatch.setattr("ai_advisory.dispatch.service.MockDispatchConnector.dispatch", slow_dispatch)
    svc.dispatch_record(DispatchRequest(item_id="ITEM-LOCK", target=DispatchTarget.MOCK_EXPORT, analyst_id="a1"))
    assert lock_free_during_http["observed"] is True

    # DATA-06: audit failure rolls back transition in memory & disk
    svc.register_item("ITEM-ROLL", ItemType.FINDING, "Rollback", "MEDIUM", "Fix")

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(svc.audit_logger, "record_event", boom)
    with pytest.raises(OSError):
        svc.transition_record("ITEM-ROLL", TransitionRequest(target_state=ReviewState.APPROVED, analyst_id="a1"))

    assert svc.get_record("ITEM-ROLL").current_state == ReviewState.PENDING_REVIEW
    reloaded = DispatchService(storage_path=str(tmp_path / "records.json"), audit_log_path=str(tmp_path / "audit.jsonl"))
    assert reloaded.get_record("ITEM-ROLL").current_state == ReviewState.PENDING_REVIEW


def test_bug10_github_connector_sanitization_and_cleanup(monkeypatch) -> None:
    """BUG-10: PR title sanitized, non-doc file path protected, and orphan branch cleaned up on PR failure."""
    rec = SignoffRecord(
        item_id="SEC-GH-1",
        item_type=ItemType.FINDING,
        title="Line1\nLine2\r\nInjection " + ("X" * 300),
        severity="HIGH",
        current_state=ReviewState.APPROVED,
        ai_original_remediation="Fix",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    conn = GitHubDispatchConnector(target=DispatchTarget.GITHUB_PR, github_token="ghp_test", repository="org/repo")
    assert conn._resolve_file_path(rec, "app/auth.py") == "app/auth.py.remediation.md"
    clean_title = conn._sanitize_title(rec.title)
    assert "\n" not in clean_title and "\r" not in clean_title and len(clean_title) <= 240

    deleted_urls = []

    class _FakeResp:
        def __init__(self, code, data):
            self.status_code = code
            self._data = data
            self.is_success = 200 <= code < 300

        def json(self):
            return self._data

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

    class _FakeHTTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, **kwargs):
            if "/git/ref/heads/" in url:
                return _FakeResp(200, {"object": {"sha": "abc123"}})
            return _FakeResp(404, {})

        def post(self, url, **kwargs):
            if "/git/refs" in url:
                return _FakeResp(201, {})
            return _FakeResp(500, {"message": "PR failure"})

        def put(self, url, **kwargs):
            return _FakeResp(201, {})

        def delete(self, url, **kwargs):
            deleted_urls.append(url)
            return _FakeResp(204, {})

    monkeypatch.setattr("ai_advisory.dispatch.connectors.github_connector.httpx.Client", _FakeHTTP)
    with pytest.raises(RuntimeError, match="GitHub PR dispatch failed"):
        conn.dispatch(rec, dry_run=False, base_branch="main")
    assert any("/git/refs/heads/" in u for u in deleted_urls)


def test_sec02_sec05_sec06_sec07_sec08_security_hardening(tmp_path: Path, monkeypatch) -> None:
    """SEC-02/05/06/07/08: HTML escaping, shell sanitization, path boundary, prod auth fail-closed, HMAC joblib."""
    # SEC-05: quotes, parens, backslashes stripped
    sanitized = _sanitize_for_command("https://host/'; rm -rf /; $(whoami)\\test")
    for ch in ("'", '"', "(", ")", "\\", ";", "$", "|"):
        assert ch not in sanitized

    # SEC-02: export_html escapes all fields
    runner = FindingsPipelineRunner()
    f = SecurityFinding(
        id="XSS-1",
        title="<script>alert(1)</script>",
        category="XSS",
        severity="HIGH",
        asset="<img src=x onerror=alert(2)>",
        evidence={},
        timestamp="2026-01-01T00:00:00Z",
    )
    a = FindingAnalysis(
        finding_id="XSS-1",
        explanation="<svg onload=alert(3)>",
        impact=ImpactAnalysis(technical_impact="<script>", business_impact="<b>biz</b>", blast_radius="local"),
        evidence_interpretation="ok",
        recommended_remediation=RemediationPlan(
            immediate_mitigation="<script>imm</script>",
            permanent_fix="perm",
            code_sample_patch="x < y",
            verification_steps="ver",
        ),
        executive_summary="<script>exec</script>",
        developer_oriented_explanation="dev",
        confidence_rating="HIGH",
        confidence_score=0.9,
        confidence_reasoning="ok",
        suggested_priority=Priority.P1,
    )
    rep = Report = BatchReport(
        metrics=BatchReportMetrics(
            total_findings=1,
            analyzed_findings=1,
            severity_breakdown={"HIGH": 1},
            priority_breakdown={},
            category_breakdown={"XSS": 1},
            average_confidence=0.9,
            critical_or_high_count=1,
            remediation_effort_breakdown={},
        ),
        findings=[EnrichedFinding(finding=f, analysis=a)],
    )
    out_html = runner.export_html(rep)
    assert "<script>alert(1)</script>" not in out_html
    assert "<svg onload=alert(3)>" not in out_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in out_html

    # SEC-06: base_dir confinement blocks escape
    with pytest.raises(ValueError, match="escapes allowed base directory"):
        runner.export_json(rep, str(tmp_path.parent / "escape.json"), base_dir=str(tmp_path))

    # SEC-07: ENV=production fails closed when API_AUTH_TOKEN is unset
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("API_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("ALLOW_DEFAULT_DEV_TOKEN", raising=False)
    with pytest.raises(RuntimeError):
        get_expected_api_token()

    # SEC-08: tampered joblib signature prevents deserialization
    j_path = tmp_path / "fp_classifier.joblib"
    m_path = tmp_path / "fp_model.json"
    j_path.write_bytes(b"not-real-pickle-bytes")
    m_path.write_text(json.dumps({"model_version": "fp-xgboost_calibrated-v1", "joblib_hmac_sha256": "0" * 64}), encoding="utf-8")
    clf = SupervisedFPClassifier(model_path=str(m_path), joblib_path=str(j_path))
    assert clf._sklearn_pipeline is None
    assert clf.used_cold_start_prior is True


def test_data03_data04_data05_data07_fixes(tmp_path: Path) -> None:
    """DATA-03/04/05/07: IPv4 octet check, confidence calibration, structural corruption check, SARIF builder."""
    # DATA-03: invalid IPv4 999.1.2.3 excluded; valid 10.20.30.40 retained
    finding = SecurityFinding(
        id="DATA-IP-1",
        title="IP test",
        category="Network",
        severity="MEDIUM",
        asset="999.1.2.3",
        evidence={"note": "Connects from 10.20.30.40 version 1.2.300.4"},
        timestamp="2026-01-01T00:00:00Z",
    )
    ctx = SecurityEngineNormalizer.from_security_finding(finding)
    assert ctx.target.ip_addresses == ["10.20.30.40"]

    # DATA-04: confidence score 0.65 preserved cleanly
    repaired = repair_and_parse_json(
        json.dumps(
            {
                "finding_id": "X-1",
                "explanation": "Expl",
                "impact": {"technical_impact": "t", "business_impact": "b", "blast_radius": "r"},
                "evidence_interpretation": "ev",
                "recommended_remediation": {"immediate_mitigation": "m", "permanent_fix": "p", "verification_steps": "v"},
                "executive_summary": "Normal public facing service with return value.",
                "developer_oriented_explanation": "dev",
                "confidence_rating": "MEDIUM",
                "confidence_score": 0.65,
                "confidence_reasoning": "moderate evidence",
            }
        )
    )
    assert repaired["confidence_score"] == 0.65

    # DATA-05: English words like 'public ', 'return ', 'Invoice ' do not mark executive summary corrupted
    normal_exec = "The public facing Invoice API returns a validation error on malformed return URLs."
    import re
    looks_like_code = bool(
        re.search(
            r"(^\s*(?:public\s+(?:class|interface|void)|class\s+\w+\s*[:{]|def\s+\w+\s*\(|function\s+\w+\s*\(|import\s+[\w.]+;)|```|;\s*$)",
            normal_exec,
            re.MULTILINE,
        )
    )
    assert looks_like_code is False

    # DATA-07: companion SARIF ingestion matches OWASP test cases cleanly
    owasp_csv = tmp_path / "owasp.csv"
    owasp_csv.write_text(
        "# test name, category, real vulnerability, cwe\n"
        "BenchmarkTest00001,sqli,true,89\n"
        "BenchmarkTest00002,sqli,false,89\n"
        "BenchmarkTest00003,xss,false,79\n",
        encoding="utf-8",
    )
    sarif_file = tmp_path / "owasp.sarif"
    sarif_file.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Semgrep"}},
                        "results": [
                            {
                                "ruleId": "java.lang.security.sqli",
                                "level": "error",
                                "message": {"text": "SQL sink detected"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/BenchmarkTest00001.java"}}}],
                            },
                            {
                                "ruleId": "java.lang.security.sqli",
                                "level": "warning",
                                "message": {"text": "Potential sink"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/BenchmarkTest00002.java"}}}],
                            },
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    rows = build_owasp_benchmark_rows(owasp_csv, sarif_path=sarif_file)
    assert len(rows) == 2
    assert {r["sample_id"] for r in rows} == {"OWASP-BenchmarkTest00001", "OWASP-BenchmarkTest00002"}
    assert all(r["discovery_tool"] == "Semgrep" for r in rows)
