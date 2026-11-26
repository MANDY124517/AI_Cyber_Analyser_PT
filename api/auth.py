"""Token-based authentication helpers for the CyberTriage FastAPI application."""

from __future__ import annotations

import hmac
import os
from typing import Optional

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

DEFAULT_DEV_API_TOKEN: str = "cybertriage-dev-token"

_bearer_scheme = HTTPBearer(
    auto_error=False,
    description="Bearer token matching the configured API_AUTH_TOKEN shared secret.",
)
_api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Shared API secret supplied via X-API-Key request header.",
)


def get_expected_api_token() -> str:
    """Return the configured shared secret token from API_AUTH_TOKEN or the dev default."""
    configured = os.getenv("API_AUTH_TOKEN", "").strip()
    return configured if configured else DEFAULT_DEV_API_TOKEN


def verify_api_token(
    bearer_creds: Optional[HTTPAuthorizationCredentials] = Security(_bearer_scheme),
    api_key: Optional[str] = Security(_api_key_header),
) -> str:
    """Validate an incoming request token via Authorization Bearer or X-API-Key.

    Raises:
        HTTPException: 401 Unauthorized when credentials are missing or invalid.

    Returns:
        The verified token string.
    """
    expected = get_expected_api_token()
    presented: Optional[str] = None

    if bearer_creds is not None and bearer_creds.scheme.lower() == "bearer":
        presented = bearer_creds.credentials.strip()
    elif api_key is not None:
        presented = api_key.strip()

    if not presented or not hmac.compare_digest(presented, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return presented
