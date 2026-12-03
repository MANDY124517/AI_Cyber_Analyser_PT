import pytest
from fastapi.testclient import TestClient
from api.auth import get_expected_api_token
from api.server import app

client = TestClient(app, headers={"Authorization": f"Bearer {get_expected_api_token()}"})


def test_api_attack_paths_generate_fast():
    """Verify POST /api/attack-paths/generate without narratives."""
    resp = client.post("/api/attack-paths/generate?narrative=false")
    assert resp.status_code == 200
    data = resp.json()

    assert "total_findings_evaluated" in data
    assert "total_paths_identified" in data
    assert "critical_paths_count" in data
    assert "key_choke_points" in data
    assert "paths" in data

    assert data["total_paths_identified"] >= 1
    assert len(data["key_choke_points"]) >= 1

    first_path = data["paths"][0]
    assert first_path["path_id"].startswith("PATH-")
    assert "title" in first_path
    assert "target_crown_jewel" in first_path
    assert "choke_point_finding_id" in first_path
    assert "choke_point_asset" in first_path
    assert "choke_point_rationale" in first_path
    assert first_path["composite_path_score"] > 0.0
    assert len(first_path["hops"]) >= 2

    first_hop = first_path["hops"][0]
    assert first_hop["step_number"] == 1
    assert "finding_id" in first_hop
    assert "stage" in first_hop
    assert "mitre_technique_id" in first_hop


def test_api_attack_paths_generate_with_narratives():
    """Verify POST /api/attack-paths/generate with AI breach narratives."""
    resp = client.post("/api/attack-paths/generate?narrative=true")
    assert resp.status_code == 200
    data = resp.json()

    paths_with_narrative = [p for p in data["paths"] if p.get("narrative") is not None]
    assert len(paths_with_narrative) > 0

    first_narrative = paths_with_narrative[0]["narrative"]
    assert "executive_scenario" in first_narrative
    assert "step_by_step_walkthrough" in first_narrative
    assert "choke_point_justification" in first_narrative
    assert "detection_guidance" in first_narrative
    assert len(first_narrative["executive_scenario"]) > 20
    assert len(first_narrative["step_by_step_walkthrough"]) >= 2


def test_api_get_attack_paths_and_detail():
    """Verify GET /api/attack-paths and GET /api/attack-paths/{path_id}."""
    # Ensure attack paths are generated
    client.post("/api/attack-paths/generate?narrative=false")
    resp = client.get("/api/attack-paths")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["paths"]) > 0

    first_id = data["paths"][0]["path_id"]
    detail_resp = client.get(f"/api/attack-paths/{first_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["path_id"] == first_id
    assert len(detail["hops"]) == len(data["paths"][0]["hops"])

    # 404 test
    not_found_resp = client.get("/api/attack-paths/PATH-NONEXISTENT")
    assert not_found_resp.status_code == 404

