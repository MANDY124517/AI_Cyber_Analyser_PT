"""Authentication tests for FastAPI token-based security on /api/* endpoints."""

from fastapi.testclient import TestClient

from api.auth import get_expected_api_token
from api.server import app


client = TestClient(app)


def test_public_health_endpoint_accessible_without_auth() -> None:
    """Health check endpoint remains publicly reachable for liveness probes."""
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_api_endpoints_reject_missing_token() -> None:
    """Requests to /api/* without credentials must fail with 401 Unauthorized."""
    for method, path in (
        ("GET", "/api/findings"),
        ("GET", "/api/report"),
        ("GET", "/api/next-checks/rules"),
        ("POST", "/api/correlation/cluster"),
    ):
        resp = client.request(method, path)
        assert resp.status_code == 401, f"Expected 401 for {method} {path}, got {resp.status_code}"


def test_api_endpoints_reject_invalid_token() -> None:
    """Requests with wrong Bearer or X-API-Key token must fail with 401 Unauthorized."""
    resp_bearer = client.get(
        "/api/findings",
        headers={"Authorization": "Bearer totally-wrong-secret"},
    )
    assert resp_bearer.status_code == 401

    resp_key = client.get(
        "/api/findings",
        headers={"X-API-Key": "totally-wrong-secret"},
    )
    assert resp_key.status_code == 401


def test_api_endpoints_accept_valid_bearer_and_api_key(monkeypatch) -> None:
    """Requests with matching API_AUTH_TOKEN via Bearer or X-API-Key succeed."""
    monkeypatch.setenv("API_AUTH_TOKEN", "ci-test-secret-token")
    assert get_expected_api_token() == "ci-test-secret-token"

    resp_bearer = client.get(
        "/api/findings",
        headers={"Authorization": "Bearer ci-test-secret-token"},
    )
    assert resp_bearer.status_code == 200

    resp_key = client.get(
        "/api/next-checks/rules",
        headers={"X-API-Key": "ci-test-secret-token"},
    )
    assert resp_key.status_code == 200
