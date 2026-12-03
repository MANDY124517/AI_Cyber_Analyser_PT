"""Pluggable transactional email delivery for OTP authentication (SMTP/Gmail, Resend, SendGrid, console fallback)."""

from __future__ import annotations

import logging
import os
import smtplib
import time
import uuid
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Optional

import httpx

logger = logging.getLogger("CyberTriageAuthEmail")


class EmailDeliveryError(RuntimeError):
    """Raised when sending an authentication email fails under strict delivery mode."""


@dataclass(frozen=True)
class DeliveryResult:
    """Result returned after attempting to send an authentication OTP email."""

    provider: str
    recipient: str
    delivered: bool
    fallback_used: bool = False
    detail: str = ""


def resolve_email_provider() -> str:
    """Resolve the active email provider from environment variables.

    Supported explicit values for AUTH_EMAIL_PROVIDER:
      - ``smtp`` (works with Gmail App Passwords or any SMTP server)
      - ``resend`` (Resend HTTP API via RESEND_API_KEY)
      - ``sendgrid`` (SendGrid v3 HTTP API via SENDGRID_API_KEY)
      - ``console`` (local dev server-console logger)
      - ``auto`` (default: resend -> sendgrid -> smtp -> console fallback)
    """
    explicit = os.getenv("AUTH_EMAIL_PROVIDER", "auto").strip().lower()
    if explicit in {"smtp", "resend", "sendgrid", "console"}:
        return explicit

    if os.getenv("RESEND_API_KEY", "").strip():
        return "resend"
    if os.getenv("SENDGRID_API_KEY", "").strip():
        return "sendgrid"
    if os.getenv("SMTP_USER", "").strip() and os.getenv("SMTP_PASSWORD", "").strip():
        return "smtp"
    return "console"


def _build_otp_text_and_html(otp_code: str, ttl_minutes: int) -> tuple[str, str]:
    """Build plain-text and HTML bodies for the single-use OTP verification email."""
    text_body = (
        "CyberTriage AI Verification Code\n"
        "--------------------------------\n\n"
        f"Your one-time session verification code is: {otp_code}\n\n"
        f"This code expires in {ttl_minutes} minute(s) and can only be used once.\n"
        "If you did not request this login, you can safely ignore this message.\n"
    )
    html_body = (
        "<div style=\"font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; "
        "max-width: 480px; margin: 0 auto; padding: 24px; background: #111214; color: #f1f3f5; "
        "border: 1px solid #2b2d33; border-radius: 8px;\">"
        "<h2 style=\"margin: 0 0 12px; font-size: 16px; color: #ffffff;\">CyberTriage AI Session Verification</h2>"
        "<p style=\"margin: 0 0 16px; font-size: 13px; color: #b4bac4;\">"
        "Enter this single-use verification code to start your authenticated session:</p>"
        f"<div style=\"font-family: monospace; font-size: 28px; font-weight: 700; letter-spacing: 6px; "
        f"padding: 14px 18px; background: #1c1d21; border: 1px solid #353840; border-radius: 6px; "
        f"text-align: center; color: #ffffff; margin-bottom: 16px;\">{otp_code}</div>"
        f"<p style=\"margin: 0; font-size: 12px; color: #8c93a0;\">"
        f"Expires in {ttl_minutes} minute(s). Never share this code with anyone.</p>"
        "</div>"
    )
    return text_body, html_body


def _send_via_smtp(recipient: str, subject: str, text_body: str, html_body: str) -> None:
    """Deliver email over SMTP (defaults tuned for Gmail STARTTLS on port 587)."""
    host = os.getenv("SMTP_HOST", "smtp.gmail.com").strip() or "smtp.gmail.com"
    port = int(os.getenv("SMTP_PORT", "587").strip() or "587")
    user = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASSWORD", "").strip()
    if "gmail.com" in host.lower():
        password = password.replace(" ", "")
    sender = os.getenv("SMTP_FROM", "").strip() or user
    use_ssl = os.getenv("SMTP_USE_SSL", "false").strip().lower() in {"1", "true", "yes"}
    use_tls = os.getenv("SMTP_USE_TLS", "true").strip().lower() in {"1", "true", "yes"}

    if not user or not password or not sender:
        raise EmailDeliveryError("SMTP_USER, SMTP_PASSWORD, and sender address are required for SMTP delivery.")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    if use_ssl or port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15) as server:
            server.login(user, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.ehlo()
            if use_tls:
                server.starttls()
                server.ehlo()
            server.login(user, password)
            server.send_message(msg)


def _parse_retry_after(resp: httpx.Response, default_wait: float) -> float:
    """Parse numeric Retry-After header when present, bounded cleanly."""
    raw = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
    if raw:
        try:
            return max(0.1, min(10.0, float(raw.strip())))
        except ValueError:
            pass
    return default_wait


def _send_via_resend(
    recipient: str,
    subject: str,
    text_body: str,
    html_body: str,
    idempotency_key: Optional[str] = None,
    max_attempts: int = 3,
) -> Optional[str]:
    """Deliver email via Resend REST API with Idempotency-Key and backoff on 429/5xx/network errors."""
    api_key = os.getenv("RESEND_API_KEY", "").strip()
    sender = os.getenv("AUTH_EMAIL_FROM", "").strip() or "CyberTriage <onboarding@resend.dev>"
    if not api_key:
        raise EmailDeliveryError("RESEND_API_KEY is required for Resend delivery.")

    idem_key = (idempotency_key or f"cybertriage-otp/{uuid.uuid4()}")[:256]
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Idempotency-Key": idem_key,
    }
    payload = {
        "from": sender,
        "to": [recipient],
        "subject": subject,
        "text": text_body,
        "html": html_body,
    }

    last_error: Optional[Exception] = None
    for attempt in range(max_attempts):
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post("https://api.resend.com/emails", headers=headers, json=payload)
        except httpx.HTTPError as exc:
            last_error = exc
            if attempt + 1 < max_attempts:
                time.sleep(0.5 * (2 ** attempt))
                continue
            raise EmailDeliveryError(f"Resend network error: {type(exc).__name__}") from exc

        if resp.status_code < 400:
            try:
                email_id = resp.json().get("id")
            except Exception:
                email_id = None
            return str(email_id) if email_id else None

        should_retry = resp.status_code == 429 or resp.status_code >= 500
        if should_retry and attempt + 1 < max_attempts:
            wait_s = _parse_retry_after(resp, 0.5 * (2 ** attempt))
            time.sleep(wait_s)
            continue

        err_msg = resp.text[:220]
        try:
            err_msg = str(resp.json().get("message") or err_msg)[:220]
        except Exception:
            pass
        raise EmailDeliveryError(f"Resend ({resp.status_code}): {err_msg}")

    raise EmailDeliveryError(f"Resend failed after {max_attempts} attempts: {last_error}")


def _send_via_sendgrid(recipient: str, subject: str, text_body: str, html_body: str) -> None:
    """Deliver email via SendGrid v3 Mail Send REST API."""
    api_key = os.getenv("SENDGRID_API_KEY", "").strip()
    sender = os.getenv("AUTH_EMAIL_FROM", "").strip() or os.getenv("SMTP_USER", "").strip()
    if not api_key or not sender:
        raise EmailDeliveryError("SENDGRID_API_KEY and AUTH_EMAIL_FROM are required for SendGrid delivery.")

    with httpx.Client(timeout=15.0) as client:
        resp = client.post(
            "https://api.sendgrid.com/v3/mail/send",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "personalizations": [{"to": [{"email": recipient}]}],
                "from": {"email": sender},
                "subject": subject,
                "content": [
                    {"type": "text/plain", "value": text_body},
                    {"type": "text/html", "value": html_body},
                ],
            },
        )
    if resp.status_code >= 400:
        raise EmailDeliveryError(f"SendGrid API failed ({resp.status_code}): {resp.text[:250]}")


def _emit_to_console(recipient: str, otp_code: str, ttl_minutes: int, reason: str = "") -> DeliveryResult:
    """Print OTP verification notice to server console for local offline development."""
    note = f" ({reason})" if reason else ""
    logger.warning(
        f"[AUTH-OTP CONSOLE FALLBACK{note}] Verification code for {recipient}: "
        f"{otp_code} (expires in {ttl_minutes} min)"
    )
    return DeliveryResult(
        provider="console",
        recipient=recipient,
        delivered=True,
        fallback_used=bool(reason),
        detail="OTP logged to server console" + note,
    )


def send_otp_email(recipient: str, otp_code: str, ttl_seconds: int = 300) -> DeliveryResult:
    """Send a one-time verification code using the configured provider with optional local console fallback."""
    ttl_minutes = max(1, (ttl_seconds + 59) // 60)
    subject = "CyberTriage AI - Session Verification Code"
    text_body, html_body = _build_otp_text_and_html(otp_code, ttl_minutes)
    provider = resolve_email_provider()

    if provider == "console":
        return _emit_to_console(recipient, otp_code, ttl_minutes)

    allow_console_fallback = os.getenv("AUTH_EMAIL_CONSOLE_FALLBACK", "true").strip().lower() in {
        "1",
        "true",
        "yes",
    } and os.getenv("ENV", "development").strip().lower() != "production"

    try:
        email_id: Optional[str] = None
        if provider == "smtp":
            _send_via_smtp(recipient, subject, text_body, html_body)
        elif provider == "resend":
            email_id = _send_via_resend(recipient, subject, text_body, html_body)
        elif provider == "sendgrid":
            _send_via_sendgrid(recipient, subject, text_body, html_body)
        else:
            raise EmailDeliveryError(f"Unsupported email provider: {provider}")

        id_suffix = f" (id={email_id})" if email_id else ""
        logger.info(f"Sent email OTP challenge to {recipient} via {provider}{id_suffix}.")
        return DeliveryResult(
            provider=provider,
            recipient=recipient,
            delivered=True,
            fallback_used=False,
            detail=f"Sent via {provider}{id_suffix}",
        )
    except Exception as exc:
        if allow_console_fallback:
            logger.error(f"Email OTP delivery via {provider} failed ({exc}); falling back to console.")
            reason_text = str(exc)[:140] if isinstance(exc, EmailDeliveryError) else f"{provider} failed: {type(exc).__name__}"
            return _emit_to_console(
                recipient,
                otp_code,
                ttl_minutes,
                reason=reason_text,
            )
        raise EmailDeliveryError(f"Failed to send verification email via {provider}: {exc}") from exc
