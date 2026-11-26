import pytest
from fastapi.testclient import TestClient
from api.auth import get_expected_api_token
from api.server import app

client = TestClient(app, headers={"Authorization": f"Bearer {get_expected_api_token()}"})


def test_api_nl_query_natural_language_prod():
    """Verify POST /api/query/natural-language for critical findings in prod."""
    resp = client.post("/api/query/natural-language", json={"query": "Show critical findings in prod"})
    assert resp.status_code == 200
    data = resp.json()

    assert "query" in data
    assert "compiled_filter" in data
    assert "interpretation" in data
    assert "total_matched" in data
    assert "matched_finding_ids" in data
    assert "matched_findings" in data
    assert "execution_time_ms" in data

    assert data["total_matched"] >= 1
    assert "SEC-001" in data["matched_finding_ids"]
    assert any(c["field"] == "severity" for c in data["compiled_filter"]["clauses"])


def test_api_nl_query_natural_language_kev():
    """Verify POST /api/query/natural-language for CISA KEV."""
    resp = client.post("/api/query/natural-language", json={"query": "Find vulnerabilities listed on CISA KEV"})
    assert resp.status_code == 200
    data = resp.json()

    assert data["total_matched"] >= 1
    assert "SEC-001" in data["matched_finding_ids"]
    assert any(c["field"] == "cisa_kev_listed" for c in data["compiled_filter"]["clauses"])


def test_api_nl_query_structured():
    """Verify POST /api/query/structured executes pre-compiled Filter AST."""
    filter_ast = {
        "raw_query": "Direct AST execution",
        "logical_operator": "AND",
        "clauses": [
            {
                "field": "severity",
                "operator": "EQ",
                "value": "CRITICAL"
            }
        ],
        "explanation": "Critical severity filter",
        "sort_by": "cvss_score",
        "sort_order": "DESC",
        "limit": 3
    }
    resp = client.post("/api/query/structured", json=filter_ast)
    assert resp.status_code == 200
    data = resp.json()

    assert data["total_matched"] >= 3
    assert len(data["matched_finding_ids"]) == 3
    assert "SEC-001" in data["matched_finding_ids"]


def test_api_query_fields():
    """Verify GET /api/query/fields catalog returns supported fields and operators."""
    resp = client.get("/api/query/fields")
    assert resp.status_code == 200
    data = resp.json()

    assert "fields" in data
    assert "operators" in data
    assert "sample_queries" in data

    field_names = [f["field"] for f in data["fields"]]
    assert "severity" in field_names
    assert "cvss_score" in field_names
    assert "epss_score" in field_names
    assert "cisa_kev_listed" in field_names
    assert "asset" in field_names
    assert "environment" in field_names
    assert "composite_risk_score" in field_names

    assert "EQ" in data["operators"]
    assert "GT" in data["operators"]
    assert "BETWEEN" in data["operators"]
    assert len(data["sample_queries"]) >= 3
