import pytest
from fastapi.testclient import TestClient
from api.auth import get_expected_api_token
from api.server import app

client = TestClient(app, headers={"Authorization": f"Bearer {get_expected_api_token()}"})


def test_api_correlation_clustering():
    """Verify POST /api/correlation/cluster and GET /api/correlation/clusters endpoints."""
    # 1. Trigger correlation on default state
    resp = client.post("/api/correlation/cluster")
    assert resp.status_code == 200
    data = resp.json()

    assert "total_raw_findings" in data
    assert "total_clusters" in data
    assert "noise_reduction_percentage" in data
    assert "clusters" in data
    assert data["total_raw_findings"] >= 5
    assert data["total_clusters"] <= data["total_raw_findings"]
    assert data["noise_reduction_percentage"] >= 0.0

    # 2. Verify cluster structure
    first_cluster = data["clusters"][0]
    assert first_cluster["cluster_id"].startswith("CORR-")
    assert "title" in first_cluster
    assert "root_cause_type" in first_cluster
    assert "total_findings" in first_cluster
    assert "max_severity" in first_cluster
    assert "max_composite_risk" in first_cluster

    # 3. Test GET /api/correlation/clusters
    get_resp = client.get("/api/correlation/clusters")
    assert get_resp.status_code == 200
    assert get_resp.json()["total_clusters"] == data["total_clusters"]

    # 4. Test GET /api/correlation/clusters/{id}
    cid = first_cluster["cluster_id"]
    detail_resp = client.get(f"/api/correlation/clusters/{cid}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["cluster"]["cluster_id"] == cid
    assert len(detail["findings"]) == first_cluster["total_findings"]


def test_api_correlation_with_narrative():
    """Verify POST /api/correlation/cluster-with-narrative produces grounded AI narratives."""
    resp = client.post("/api/correlation/cluster-with-narrative")
    assert resp.status_code == 200
    data = resp.json()

    # Check that at least one cluster has an attached narrative
    clusters_with_narrative = [c for c in data["clusters"] if c.get("narrative") is not None]
    assert len(clusters_with_narrative) > 0

    narrative = clusters_with_narrative[0]["narrative"]
    assert "root_cause_summary" in narrative
    assert "shared_mechanism" in narrative
    assert "blast_radius_summary" in narrative
    assert "unified_remediation_strategy" in narrative
    assert len(narrative["root_cause_summary"]) > 10

