"""
Integration Tests for Milestone 4: Next-Check Advisory Scanner REST API.
"""

import pytest
from fastapi.testclient import TestClient
from api.auth import get_expected_api_token
from api.server import app, next_check_pipeline

client = TestClient(app, headers={"Authorization": f"Bearer {get_expected_api_token()}"})
next_check_pipeline.advisor.provider = "offline"


def test_api_get_next_check_rules():
    """Verify GET /api/next-checks/rules returns catalog."""
    resp = client.get("/api/next-checks/rules")
    assert resp.status_code == 200
    data = resp.json()
    assert "total_rules" in data
    assert "rules" in data
    assert data["total_rules"] >= 10
    first_rule = data["rules"][0]
    assert "rule_id" in first_rule
    assert "safety_rating" in first_rule
    assert "command_template" in first_rule


def test_api_generate_next_check_plan_single():
    """Verify POST /api/next-checks/plan/{id} for a valid finding."""
    resp = client.post("/api/next-checks/plan/SEC-001?use_ai=false")
    assert resp.status_code == 200
    data = resp.json()

    assert data["finding_id"] == "SEC-001"
    assert "finding_title" in data
    assert "asset" in data
    assert data["total_checks"] >= 1
    assert "executive_rationale" in data
    assert len(data["suggestions"]) >= 1

    first_sugg = data["suggestions"][0]
    assert first_sugg["check_id"].startswith("NC-SEC-001-")
    assert "command_template" in first_sugg
    assert first_sugg["safety_rating"] in ["SAFE_READ_ONLY", "LOW_IMPACT_PROBE", "POTENTIALLY_INTRUSIVE"]
    assert isinstance(first_sugg["authorization_required"], bool)


def test_api_generate_next_check_plan_not_found():
    """Verify POST /api/next-checks/plan/{id} returns 404 for nonexistent finding."""
    resp = client.post("/api/next-checks/plan/NONEXISTENT-999")
    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"].lower()


def test_api_generate_next_checks_batch():
    """Verify POST /api/next-checks/batch generates global verification playbook."""
    resp = client.post("/api/next-checks/batch?safe_only=false")
    assert resp.status_code == 200
    data = resp.json()

    assert "total_findings_evaluated" in data
    assert "total_checks_generated" in data
    assert data["total_findings_evaluated"] >= 1
    assert data["total_checks_generated"] >= 1
    assert "plans" in data
    assert len(data["plans"]) == data["total_findings_evaluated"]


def test_api_generate_next_checks_batch_safe_only():
    """Verify POST /api/next-checks/batch?safe_only=true filters to only SAFE_READ_ONLY."""
    resp = client.post("/api/next-checks/batch?safe_only=true")
    assert resp.status_code == 200
    data = resp.json()

    assert data["intrusive_count"] == 0
    assert data["low_impact_count"] == 0
    for plan in data["plans"]:
        assert plan["intrusive_checks_count"] == 0
        assert plan["low_impact_count"] == 0
        for s in plan["suggestions"]:
            assert s["safety_rating"] == "SAFE_READ_ONLY"
            assert s["authorization_required"] is False

