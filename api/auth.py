"""Session-scoped Email OTP & API token authentication helpers for CyberTriage FastAPI."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set

from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from api.email_delivery import DeliveryResult, EmailDeliveryError, resolve_email_provider, send_otp_email

logger = logging.getLogger("CyberTriageAuth")

DEFAULT_DEV_API_TOKEN: str = "cybertriage-dev-token"
SESSION_COOKIE_NAME: str = "cybertriage_session"

_EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

_bearer_scheme = HTTPBearer(
    auto_error=False,
    description="Bearer token matching API_AUTH_TOKEN or an email-verified session token.",
)
_api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Shared API secret supplied via X-API-Key request header.",
)


class OTPCooldownError(ValueError):
    """Raised when an OTP request violates the per-email resend cooldown window."""

    def __init__(self, retry_after_seconds: int) -> None:
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        super().__init__(f"Please wait {self.retry_after_seconds}s before requesting another code.")


class OTPVerificationError(ValueError):
    """Raised when an OTP verification code is invalid, expired, or exhausted."""


@dataclass
class _OTPChallenge:
    """In-memory single-use OTP challenge storing only the keyed HMAC digest."""

    email: str
    otp_hmac: str
    expires_at: float
    last_sent_at: float
    attempts_left: int


@dataclass(frozen=True)
class SessionTokenResult:
    """Issued signed session token metadata returned after successful OTP verification."""

    token: str
    email: str
    jti: str
    expires_at: str
    ttl_seconds: int


def get_expected_api_token() -> str:
    """Return the configured shared secret token from API_AUTH_TOKEN, failing closed in production."""
    configured = os.getenv("API_AUTH_TOKEN", "").strip()
    if configured:
        return configured
    is_prod = os.getenv("ENV", "development").strip().lower() == "production"
    allow_dev = os.getenv("ALLOW_DEFAULT_DEV_TOKEN", "false").strip().lower() in {"1", "true", "yes"}
    if is_prod and not allow_dev:
        raise RuntimeError("API_AUTH_TOKEN must be configured when ENV=production.")
    return DEFAULT_DEV_API_TOKEN


def get_session_signing_secret() -> bytes:
    """Return the HMAC key used to sign OTP digests and short-lived session tokens."""
    configured = os.getenv("SESSION_SIGNING_SECRET", "").strip()
    if configured:
        return configured.encode("utf-8")
    derived_seed = f"cybertriage-session-key:{get_expected_api_token()}".encode("utf-8")
    return hashlib.sha256(derived_seed).digest()


def _b64url_encode(raw: bytes) -> str:
    """Encode bytes using unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    """Decode unpadded URL-safe base64 string."""
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _normalize_email(email: str) -> str:
    """Canonicalize and validate email address format."""
    cleaned = str(email or "").strip().lower()
    if not _EMAIL_REGEX.match(cleaned):
        raise ValueError("Please provide a valid email address.")
    return cleaned


def _get_allowed_emails() -> Optional[Set[str]]:
    """Return configured allowlisted emails, or None unless an allowlist is explicitly required."""
    raw = os.getenv("AUTH_ALLOWED_EMAILS", "").strip()
    if raw:
        allowed = {entry.strip().lower() for entry in raw.split(",") if entry.strip()}
        return allowed if allowed else set()
    require_allowlist = os.getenv("AUTH_REQUIRE_ALLOWLIST", "false").strip().lower() in {"1", "true", "yes"}
    if require_allowlist:
        return set()
    return None


class EmailOTPAuthManager:
    """Manages single-use Email OTP challenges and signed per-session tokens."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._challenges: Dict[str, _OTPChallenge] = {}
        self._revoked_jtis: Dict[str, float] = {}

    def clear_state(self) -> None:
        """Reset in-memory challenges and revocations (used in tests)."""
        with self._lock:
            self._challenges.clear()
            self._revoked_jtis.clear()

    @staticmethod
    def _otp_ttl_seconds() -> int:
        return max(60, int(os.getenv("AUTH_OTP_TTL_SECONDS", "300") or "300"))

    @staticmethod
    def _otp_cooldown_seconds() -> int:
        return max(0, int(os.getenv("AUTH_OTP_COOLDOWN_SECONDS", "30") or "30"))

    @staticmethod
    def _otp_max_attempts() -> int:
        return max(1, int(os.getenv("AUTH_OTP_MAX_ATTEMPTS", "5") or "5"))

    @staticmethod
    def session_ttl_minutes() -> int:
        return max(5, int(os.getenv("AUTH_SESSION_TTL_MINUTES", "30") or "30"))

    @staticmethod
    def _hash_otp(email: str, code: str) -> str:
        secret = get_session_signing_secret()
        payload = f"{email}:{code}".encode("utf-8")
        return hmac.new(secret, payload, hashlib.sha256).hexdigest()

    def _prune_expired_locked(self, now: float) -> None:
        expired_emails = [e for e, ch in self._challenges.items() if ch.expires_at <= now]
        for e in expired_emails:
            del self._challenges[e]
        expired_jtis = [jti for jti, exp in self._revoked_jtis.items() if exp <= now]
        for jti in expired_jtis:
            del self._revoked_jtis[jti]

    def request_challenge(self, email: str) -> Dict[str, Any]:
        """Generate and email a fresh single-use 6-digit verification code for the email."""
        normalized = _normalize_email(email)
        now = time.time()
        ttl = self._otp_ttl_seconds()
        cooldown = self._otp_cooldown_seconds()
        max_attempts = self._otp_max_attempts()

        with self._lock:
            self._prune_expired_locked(now)
            existing = self._challenges.get(normalized)
            if existing is not None and cooldown > 0:
                elapsed = now - existing.last_sent_at
                if elapsed < cooldown:
                    raise OTPCooldownError(int(cooldown - elapsed) + 1)

            allowed = _get_allowed_emails()
            if allowed is not None and normalized not in allowed:
                # Generic non-enumerating response; do not send email to unauthorized addresses.
                logger.warning(f"Rejected OTP request for non-allowlisted email: {normalized}")
                return {
                    "sent": True,
                    "provider": resolve_email_provider(),
                    "cooldown_seconds": cooldown,
                    "expires_in_seconds": ttl,
                    "message": "If this email is authorized, a verification code has been sent.",
                }

            otp_code = f"{secrets.randbelow(1_000_000):06d}"
            challenge = _OTPChallenge(
                email=normalized,
                otp_hmac=self._hash_otp(normalized, otp_code),
                expires_at=now + ttl,
                last_sent_at=now,
                attempts_left=max_attempts,
            )
            self._challenges[normalized] = challenge

        try:
            delivery: DeliveryResult = send_otp_email(normalized, otp_code, ttl_seconds=ttl)
        except EmailDeliveryError:
            with self._lock:
                self._challenges.pop(normalized, None)
            raise

        return {
            "sent": delivery.delivered,
            "provider": delivery.provider,
            "fallback_used": delivery.fallback_used,
            "detail": delivery.detail,
            "cooldown_seconds": cooldown,
            "expires_in_seconds": ttl,
            "message": "If this email is authorized, a verification code has been sent.",
        }

    def verify_challenge(self, email: str, code: str) -> SessionTokenResult:
        """Verify a single-use OTP code and mint a signed session token."""
        normalized = _normalize_email(email)
        cleaned_code = str(code or "").strip()
        if not cleaned_code:
            raise OTPVerificationError("Verification code is required.")

        now = time.time()
        with self._lock:
            self._prune_expired_locked(now)
            challenge = self._challenges.get(normalized)
            if challenge is None:
                raise OTPVerificationError("Invalid or expired verification code.")
            if challenge.attempts_left <= 0:
                self._challenges.pop(normalized, None)
                raise OTPVerificationError("Too many failed attempts. Please request a new code.")

            expected_hmac = challenge.otp_hmac
            candidate_hmac = self._hash_otp(normalized, cleaned_code)
            if not hmac.compare_digest(candidate_hmac, expected_hmac):
                challenge.attempts_left -= 1
                if challenge.attempts_left <= 0:
                    self._challenges.pop(normalized, None)
                    raise OTPVerificationError("Too many failed attempts. Please request a new code.")
                raise OTPVerificationError(
                    f"Invalid verification code ({challenge.attempts_left} attempt(s) remaining)."
                )

            # Enforce single-use by deleting challenge immediately upon match.
            self._challenges.pop(normalized, None)

        return self.issue_session_token(normalized)

    def issue_session_token(self, email: str) -> SessionTokenResult:
        """Mint a short-lived HMAC-SHA256 signed session token for a verified email."""
        ttl_seconds = self.session_ttl_minutes() * 60
        iat = int(time.time())
        exp = iat + ttl_seconds
        jti = secrets.token_hex(16)
        payload = {
            "sub": email,
            "jti": jti,
            "iat": iat,
            "exp": exp,
            "auth_method": "email_otp",
        }
        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig = hmac.new(get_session_signing_secret(), payload_b64.encode("ascii"), hashlib.sha256).digest()
        token = f"{payload_b64}.{_b64url_encode(sig)}"
        expires_iso = datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()
        return SessionTokenResult(
            token=token,
            email=email,
            jti=jti,
            expires_at=expires_iso,
            ttl_seconds=ttl_seconds,
        )

    def verify_session_token(self, token: Optional[str]) -> Optional[Dict[str, Any]]:
        """Validate signed session token signature, expiry, and revocation status."""
        if not token or "." not in token:
            return None
        try:
            payload_b64, sig_b64 = token.strip().split(".", 1)
            expected_sig = hmac.new(
                get_session_signing_secret(),
                payload_b64.encode("ascii"),
                hashlib.sha256,
            ).digest()
            presented_sig = _b64url_decode(sig_b64)
            if not hmac.compare_digest(presented_sig, expected_sig):
                return None
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception:
            return None

        now = time.time()
        exp = float(payload.get("exp") or 0)
        jti = str(payload.get("jti") or "")
        sub = str(payload.get("sub") or "")
        if not sub or not jti or exp <= now:
            return None

        with self._lock:
            self._prune_expired_locked(now)
            if jti in self._revoked_jtis:
                return None

        return payload

    def revoke_session_token(self, token: Optional[str]) -> bool:
        """Revoke a signed session token so subsequent calls require a fresh email OTP."""
        payload = self.verify_session_token(token)
        if not payload:
            return False
        with self._lock:
            self._revoked_jtis[str(payload["jti"])] = float(payload["exp"])
        return True


otp_manager = EmailOTPAuthManager()


def _extract_presented_auth(
    request: Optional[Request],
    bearer_creds: Optional[HTTPAuthorizationCredentials],
    api_key: Optional[str],
) -> tuple[Optional[str], Optional[str]]:
    """Inspect Bearer header, X-API-Key, or HttpOnly session cookie and return (actor, method)."""
    expected_static: Optional[str] = None
    try:
        expected_static = get_expected_api_token()
    except RuntimeError:
        expected_static = None

    if bearer_creds is not None and bearer_creds.scheme.lower() == "bearer":
        raw_bearer = bearer_creds.credentials.strip()
        if expected_static and raw_bearer and hmac.compare_digest(raw_bearer, expected_static):
            return raw_bearer, "api_token"
        session_payload = otp_manager.verify_session_token(raw_bearer)
        if session_payload is not None:
            return str(session_payload["sub"]), "email_otp"

    if api_key is not None and expected_static:
        raw_key = api_key.strip()
        if raw_key and hmac.compare_digest(raw_key, expected_static):
            return raw_key, "api_key"

    if request is not None:
        cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
        session_payload = otp_manager.verify_session_token(cookie_token)
        if session_payload is not None:
            return str(session_payload["sub"]), "email_otp"

    return None, None


def get_optional_session_info(
    request: Request,
    bearer_creds: Optional[HTTPAuthorizationCredentials] = Security(_bearer_scheme),
    api_key: Optional[str] = Security(_api_key_header),
) -> Dict[str, Any]:
    """Return current session authentication state without rejecting unauthenticated callers."""
    actor, method = _extract_presented_auth(request, bearer_creds, api_key)
    expires_at: Optional[str] = None
    if method == "email_otp":
        token_candidate = request.cookies.get(SESSION_COOKIE_NAME)
        if not token_candidate and bearer_creds and bearer_creds.scheme.lower() == "bearer":
            token_candidate = bearer_creds.credentials.strip()
        payload = otp_manager.verify_session_token(token_candidate)
        if payload:
            expires_at = datetime.fromtimestamp(float(payload["exp"]), tz=timezone.utc).isoformat()

    return {
        "authenticated": actor is not None,
        "actor": actor if method == "email_otp" else ("api-token" if actor else None),
        "auth_method": method,
        "expires_at": expires_at,
        "email_provider": resolve_email_provider(),
        "session_ttl_minutes": otp_manager.session_ttl_minutes(),
        "allow_api_token_fallback": os.getenv("AUTH_ALLOW_API_TOKEN_UI", "true").strip().lower() in {"1", "true", "yes"},
    }


def verify_api_token(
    request: Request,
    bearer_creds: Optional[HTTPAuthorizationCredentials] = Security(_bearer_scheme),
    api_key: Optional[str] = Security(_api_key_header),
) -> str:
    """Validate an incoming request via Bearer token, X-API-Key, or verified Email OTP session cookie.

    Raises:
        HTTPException: 401 Unauthorized when credentials are missing, expired, or invalid.

    Returns:
        The verified actor email or static token string.
    """
    actor, method = _extract_presented_auth(request, bearer_creds, api_key)
    if not actor or not method:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    request.state.auth_actor = actor if method == "email_otp" else "api-token"
    request.state.auth_method = method
    return actor
