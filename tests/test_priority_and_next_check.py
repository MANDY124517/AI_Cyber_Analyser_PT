"""Tests for Priority enum handling and MITRE ATT&CK Next-Check Suggester."""

import asyncio
from unittest.mock import AsyncMock

from ai_advisory.models import PRIORITY_DISPLAY_MAP, Priority
from ai_advisory.next_check import NextCheckSuggester, SuggestedCheck, suggest_next_checks
from ai_advisory.nl_query.executor import DeterministicQueryExecutor
from ai_advisory.models import StructuredFilterQuery
from models import FindingAnalysis, ImpactAnalysis, RemediationPlan, SecurityFinding
from pipeline.runner import FindingsPipelineRunner


def test_priority_enum_ordering_and_display_mapping() -> None:
    """Verify Priority enum supports direct comparison, sorting, and display mapping."""
    assert Priority.P0 < Priority.P1 < Priority.P2 < Priority.P3
    assert Priority.P3 > Priority.P2 > Priority.P1 > Priority.P0
    assert Priority.P0 <= Priority.P0
    assert Priority.P2 >= Priority.P1

    unsorted = [Priority.P3, Priority.P1, Priority.P0, Priority.P2]
    assert sorted(unsorted) == [Priority.P0, Priority.P1, Priority.P2, Priority.P3]

    assert PRIORITY_DISPLAY_MAP[Priority.P0] == "P0 - Critical"
    assert Priority.P1.display_name == "P1 - High"
    assert Priority.P2.tier_label == "P2 - Scheduled Sprint Fix"
    assert str(Priority.P3) == "P3 - Low"

    assert Priority.from_str("P0 - Immediate Action Required") == Priority.P0
    assert Priority.from_str("CRITICAL") == Priority.P0
    assert Priority.from_str("P2 - Medium") == Priority.P2


def test_nl_query_executor_sorts_by_priority_enum() -> None:
    """Verify query executor sorts priority_tier via Priority enum weights."""
    records = [
        {"id": "F-LOW", "prioritization": {"priority_tier": "P3 - Informational / Risk Accepted"}},
        {"id": "F-CRIT", "prioritization": {"priority_tier": "P0 - Immediate Action Required"}},
        {"id": "F-MED", "prioritization": {"priority_tier": "P2 - Scheduled Sprint Fix"}},
        {"id": "F-HIGH", "prioritization": {"priority_tier": "P1 - High Priority Patch"}},
    ]
    q = StructuredFilterQuery(
        raw_query="sort by priority",
        explanation="Sort all by priority descending",
        sort_by="priority_tier",
        sort_order="DESC",
    )
    res = DeterministicQueryExecutor.execute(q, records)
    assert res.matched_finding_ids == ["F-CRIT", "F-HIGH", "F-MED", "F-LOW"]


def test_next_check_suggester_exposed_ssh_service() -> None:
    """Verify exposed SSH service suggests ssh-banner-grab and ssh-brute-force."""
    ssh_finding = SecurityFinding(
        id="SEC-SSH-01",
        title="Exposed OpenSSH Service on Public Bastion",
        category="Exposed Services",
        severity="HIGH",
        asset="bastion.example.com",
        component="openssh:8.9p1",
        endpoint="22/tcp",
        timestamp="2026-11-01T00:00:00Z",
        evidence={"open_ports": [22], "services": {"22": "OpenSSH 8.9p1"}},
    )

    suggestions = suggest_next_checks(ssh_finding)
    assert len(suggestions) >= 2
    assert all(isinstance(s, SuggestedCheck) for s in suggestions)

    ids = [s.id for s in suggestions]
    assert "ssh-banner-grab" in ids
    assert "ssh-brute-force" in ids
    for s in suggestions:
        assert s.id
        assert len(s.description) > 10


def test_next_check_suggester_mitre_technique_mapping() -> None:
    """Verify MITRE ATT&CK technique IDs map to expected logical checks."""
    suggester = NextCheckSuggester()
    finding = {
        "id": "SEC-CRED-01",
        "title": "Exposed Cloud API Token",
        "category": "Secret Leak",
        "severity": "CRITICAL",
        "asset": "repo.internal",
    }
    checks = suggester.suggest(finding, mitre_techniques=["T1552 - Unsecured Credentials"])
    check_ids = [c.id for c in checks]
    assert "credential-scope-check" in check_ids
    assert "cloudtrail-usage-audit" in check_ids


def test_runner_wires_next_checks_and_priority_enum_into_output() -> None:
    """Verify FindingsPipelineRunner attaches next_checks and Priority enum to analysis output."""
    runner = FindingsPipelineRunner(provider="offline")
    mock_analysis = FindingAnalysis(
        explanation="Exposed SSH port 22 with weak configuration.",
        impact=ImpactAnalysis(
            technical_impact="Unauthorized SSH access.",
            business_impact="Host compromise.",
            blast_radius="Bastion host.",
        ),
        evidence_interpretation="Port 22 banner observed.",
        recommended_remediation=RemediationPlan(
            immediate_mitigation="Restrict port 22 ingress.",
            permanent_fix="Enforce key-only authentication.",
            verification_steps="Verify sshd_config.",
        ),
        executive_summary="SSH exposed on bastion host.",
        developer_oriented_explanation="Harden sshd_config.",
        confidence_reasoning="Confirmed open port 22.",
        confidence_score=0.95,
        confidence_rating="HIGH",
        remediation_effort="Low",
        suggested_priority=Priority.P2,
        mitre_tactics_techniques=["T1021.004 - Remote Services: SSH"],
    )
    runner.engine.analyze_finding = AsyncMock(return_value=mock_analysis)

    ssh_finding = SecurityFinding(
        id="SEC-SSH-02",
        title="Exposed SSH Daemon on Bastion",
        category="Exposed Services",
        severity="HIGH",
        asset="bastion.corp.internal",
        endpoint="22/tcp",
        timestamp="2026-11-01T00:00:00Z",
        evidence={"open_ports": [22], "services": {"22": "OpenSSH"}},
    )

    enriched = asyncio.run(runner.analyze_single(ssh_finding))
    assert enriched.analysis is not None
    assert isinstance(enriched.analysis.suggested_priority, Priority)
    assert len(enriched.next_checks) >= 2
    assert len(enriched.analysis.next_checks) >= 2

    check_ids = [c.id for c in enriched.analysis.next_checks]
    assert "ssh-banner-grab" in check_ids
    assert "ssh-brute-force" in check_ids

    report = runner.compile_report([enriched])
    md = runner.export_markdown(report)
    assert "ssh-banner-grab" in md
    assert "Suggested Next Checks" in md
