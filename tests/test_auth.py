"""Authentication tests for API token and per-session Email OTP security on /api/* endpoints."""

from fastapi.testclient import TestClient

from api import email_delivery
from api.auth import get_expected_api_token, otp_manager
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


def test_email_otp_session_lifecycle_single_use_and_logout(monkeypatch) -> None:
    """Verify per-session Email OTP issuance, cookie auth, single-use replay rejection, and logout revocation."""
    otp_manager.clear_state()
    monkeypatch.setenv("AUTH_ALLOWED_EMAILS", "analyst@cybertriage.local")
    monkeypatch.setenv("AUTH_OTP_COOLDOWN_SECONDS", "30")

    sent_codes = []

    def fake_send(recipient: str, otp_code: str, ttl_seconds: int = 300):
        sent_codes.append((recipient, otp_code))
        return email_delivery.DeliveryResult(provider="smtp", recipient=recipient, delivered=True)

    monkeypatch.setattr("api.auth.send_otp_email", fake_send)

    with TestClient(app) as local_client:
        # Unauthenticated session check reports false without raising 401
        sess = local_client.get("/api/auth/session")
        assert sess.status_code == 200
        assert sess.json()["authenticated"] is False

        # Non-allowlisted email returns generic 200 without sending email
        ignored = local_client.post("/api/auth/request-token", json={"email": "intruder@evil.test"})
        assert ignored.status_code == 200
        assert len(sent_codes) == 0

        # Allowlisted email receives a fresh 6-digit code
        req_resp = local_client.post("/api/auth/request-token", json={"email": "Analyst@CyberTriage.local"})
        assert req_resp.status_code == 200
        assert req_resp.json()["provider"] == "smtp"
        assert len(sent_codes) == 1
        recipient, otp_code = sent_codes[0]
        assert recipient == "analyst@cybertriage.local"
        assert len(otp_code) == 6 and otp_code.isdigit()

        # Immediate resend hits cooldown (429)
        cooldown_resp = local_client.post("/api/auth/request-token", json={"email": "analyst@cybertriage.local"})
        assert cooldown_resp.status_code == 429

        # Valid OTP sets HttpOnly session cookie and returns bearer session token
        ver_resp = local_client.post(
            "/api/auth/verify-token",
            json={"email": "analyst@cybertriage.local", "code": otp_code},
        )
        assert ver_resp.status_code == 200
        ver_data = ver_resp.json()
        assert ver_data["authenticated"] is True
        assert ver_data["email"] == "analyst@cybertriage.local"
        session_token = ver_data["access_token"]

        # Replaying the same single-use OTP must fail
        replay = local_client.post(
            "/api/auth/verify-token",
            json={"email": "analyst@cybertriage.local", "code": otp_code},
        )
        assert replay.status_code == 401

        # Protected API calls succeed via cookie and via Bearer token
        assert local_client.get("/api/findings").status_code == 200
        sess_active = local_client.get("/api/auth/session")
        assert sess_active.json()["authenticated"] is True
        assert sess_active.json()["actor"] == "analyst@cybertriage.local"

        # Logout revokes both cookie and session token
        logout_resp = local_client.post("/api/auth/logout")
        assert logout_resp.status_code == 200
        assert logout_resp.json()["revoked"] is True

        assert local_client.get("/api/findings").status_code == 401
        assert (
            local_client.get("/api/findings", headers={"Authorization": f"Bearer {session_token}"}).status_code
            == 401
        )


def test_email_otp_lockout_after_failed_attempts(monkeypatch) -> None:
    """Exceeding max verification attempts invalidates the active challenge."""
    otp_manager.clear_state()
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("AUTH_ALLOWED_EMAILS", raising=False)
    monkeypatch.delenv("AUTH_REQUIRE_ALLOWLIST", raising=False)
    monkeypatch.setenv("AUTH_OTP_MAX_ATTEMPTS", "2")
    monkeypatch.setenv("AUTH_OTP_COOLDOWN_SECONDS", "0")

    captured = []
    monkeypatch.setattr(
        "api.auth.send_otp_email",
        lambda recipient, otp_code, ttl_seconds=300: (
            captured.append(otp_code),
            email_delivery.DeliveryResult(provider="console", recipient=recipient, delivered=True),
        )[1],
    )

    assert client.post("/api/auth/request-token", json={"email": "sec@example.com"}).status_code == 200
    good_code = captured[0]
    wrong_code = "000000" if good_code != "000000" else "999999"

    assert client.post("/api/auth/verify-token", json={"email": "sec@example.com", "code": wrong_code}).status_code == 401
    assert client.post("/api/auth/verify-token", json={"email": "sec@example.com", "code": wrong_code}).status_code == 401
    # Even the previously valid code is now locked out
    assert client.post("/api/auth/verify-token", json={"email": "sec@example.com", "code": good_code}).status_code == 401


def test_email_delivery_providers_and_console_fallback(monkeypatch) -> None:
    """Verify SMTP/Resend/SendGrid provider selection and automatic local console fallback."""
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.delenv("SENDGRID_API_KEY", raising=False)
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    monkeypatch.setenv("AUTH_EMAIL_PROVIDER", "auto")

    assert email_delivery.resolve_email_provider() == "console"
    res_console = email_delivery.send_otp_email("dev@example.com", "123456", ttl_seconds=300)
    assert res_console.provider == "console"
    assert res_console.delivered is True

    # Test auto-selection & SMTP failure falling back cleanly to console in dev
    monkeypatch.setenv("SMTP_USER", "sender@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "app-password")
    monkeypatch.setenv("AUTH_EMAIL_CONSOLE_FALLBACK", "true")
    monkeypatch.setenv("ENV", "development")
    assert email_delivery.resolve_email_provider() == "smtp"

    def fail_smtp(*args, **kwargs):
        raise OSError("SMTP unreachable")

    monkeypatch.setattr(email_delivery, "_send_via_smtp", fail_smtp)
    res_fb = email_delivery.send_otp_email("dev@example.com", "654321", ttl_seconds=300)
    assert res_fb.provider == "console"
    assert res_fb.fallback_used is True

    # Strict mode raises EmailDeliveryError when fallback disabled
    monkeypatch.setenv("AUTH_EMAIL_CONSOLE_FALLBACK", "false")
    try:
        email_delivery.send_otp_email("dev@example.com", "654321", ttl_seconds=300)
        assert False, "Expected EmailDeliveryError"
    except email_delivery.EmailDeliveryError:
        pass


def test_gmail_smtp_strips_app_password_spaces(monkeypatch) -> None:
    """Gmail App Passwords copied with spaces must be normalized before SMTP login."""
    monkeypatch.setenv("AUTH_EMAIL_PROVIDER", "smtp")
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USER", "analyst@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "abcd efgh ijkl mnop")
    monkeypatch.setenv("AUTH_EMAIL_CONSOLE_FALLBACK", "false")

    recorded = {}

    class DummySMTP:
        def __init__(self, host, port, timeout=15):
            recorded["host"] = host
            recorded["port"] = port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            pass

        def starttls(self):
            recorded["tls"] = True

        def login(self, user, password):
            recorded["user"] = user
            recorded["password"] = password

        def send_message(self, msg):
            recorded["to"] = msg["To"]

    monkeypatch.setattr(email_delivery.smtplib, "SMTP", DummySMTP)
    res = email_delivery.send_otp_email("recipient@example.com", "778899", ttl_seconds=300)
    assert res.provider == "smtp"
    assert res.delivered is True
    assert recorded["host"] == "smtp.gmail.com"
    assert recorded["password"] == "abcdefghijklmnop"
    assert recorded["tls"] is True


def test_resend_uses_idempotency_key_and_retries_only_transient_errors(monkeypatch) -> None:
    """Verify Resend sends Idempotency-Key, retries 429/500 with backoff, and stops on 403."""
    monkeypatch.setenv("AUTH_EMAIL_PROVIDER", "resend")
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.setenv("AUTH_EMAIL_CONSOLE_FALLBACK", "false")
    monkeypatch.setattr(email_delivery.time, "sleep", lambda _s: None)

    calls = []

    class FakeResp:
        def __init__(self, status_code, body, headers=None):
            self.status_code = status_code
            self._body = body
            self.headers = headers or {}
            self.text = str(body)

        def json(self):
            return self._body

    responses = [
        FakeResp(429, {"message": "Rate limited"}, {"Retry-After": "1"}),
        FakeResp(500, {"message": "Server error"}),
        FakeResp(200, {"id": "email_12345"}),
    ]

    class FakeClient:
        def __init__(self, timeout=15.0):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, headers=None, json=None):
            calls.append((url, headers, json))
            return responses.pop(0)

    monkeypatch.setattr(email_delivery.httpx, "Client", FakeClient)
    res = email_delivery.send_otp_email("delivered@resend.dev", "112233", ttl_seconds=300)
    assert res.provider == "resend"
    assert res.delivered is True
    assert "email_12345" in res.detail
    assert len(calls) == 3
    idem_keys = {c[1]["Idempotency-Key"] for c in calls}
    assert len(idem_keys) == 1

    # Non-retryable 403 must fail on first attempt
    calls.clear()
    responses.extend([FakeResp(403, {"message": "Domain unverified"})])
    try:
        email_delivery.send_otp_email("other@example.com", "112233", ttl_seconds=300)
        assert False, "Expected EmailDeliveryError on 403"
    except email_delivery.EmailDeliveryError as exc:
        assert "403" in str(exc)
    assert len(calls) == 1
