"""MITRE ATT&CK-driven Next-Check Suggester for security findings.

Maps MITRE ATT&CK techniques and exposed service telemetry (such as SSH, Redis,
web injection, SSRF, and credential exposure) to concrete, concise follow-up
verification checks with stable identifiers and short descriptions.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

from pydantic import BaseModel, Field

from ai_advisory.attack_path.mitre_mapper import MITREMapper


class SuggestedCheck(BaseModel):
    """Lightweight follow-up verification check mapped from MITRE ATT&CK."""

    id: str = Field(..., description="Unique kebab-case check identifier (e.g. ssh-banner-grab)")
    description: str = Field(..., description="Short actionable description of the check")
    mitre_technique: Optional[str] = Field(
        None, description="MITRE ATT&CK technique ID associated with this check (e.g. T1046)"
    )


MITRE_TECHNIQUE_REGEX = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)

MITRE_NEXT_CHECK_CATALOG: Dict[str, List[SuggestedCheck]] = {
    "T1021.004": [
        SuggestedCheck(
            id="ssh-banner-grab",
            description="Grab the SSH service banner and protocol version to identify outdated or vulnerable daemon builds.",
            mitre_technique="T1021.004",
        ),
        SuggestedCheck(
            id="ssh-brute-force",
            description="Verify SSH authentication rate-limiting, fail2ban/lockout enforcement, and weak credential resistance.",
            mitre_technique="T1021.004",
        ),
        SuggestedCheck(
            id="ssh-cipher-audit",
            description="Enumerate supported SSH key-exchange and encryption algorithms for deprecated ciphers.",
            mitre_technique="T1021.004",
        ),
    ],
    "T1046": [
        SuggestedCheck(
            id="service-banner-grab",
            description="Capture exposed service banners and software versions across open network ports.",
            mitre_technique="T1046",
        ),
        SuggestedCheck(
            id="unauth-service-probe",
            description="Test whether the exposed network service permits unauthenticated read or administrative commands.",
            mitre_technique="T1046",
        ),
    ],
    "T1110": [
        SuggestedCheck(
            id="auth-rate-limit-check",
            description="Verify login throttling, account lockout thresholds, and MFA enforcement on authentication endpoints.",
            mitre_technique="T1110",
        ),
        SuggestedCheck(
            id="default-credential-audit",
            description="Check exposed administrative and remote login services for default or weak credentials.",
            mitre_technique="T1110",
        ),
    ],
    "T1190": [
        SuggestedCheck(
            id="waf-input-validation-check",
            description="Verify perimeter WAF rules and strict server-side input validation against exploit payloads.",
            mitre_technique="T1190",
        ),
        SuggestedCheck(
            id="egress-isolation-check",
            description="Confirm outbound network ACLs block unauthorized external callbacks (LDAP, RMI, DNS, HTTP).",
            mitre_technique="T1190",
        ),
    ],
    "T1059": [
        SuggestedCheck(
            id="command-execution-boundary-check",
            description="Audit OS command execution sinks for strict allow-lists and shell metacharacter neutralization.",
            mitre_technique="T1059",
        ),
        SuggestedCheck(
            id="process-privilege-audit",
            description="Verify service runtime user runs with least-privilege permissions and read-only filesystem mounts.",
            mitre_technique="T1059",
        ),
    ],
    "T1078": [
        SuggestedCheck(
            id="token-signature-enforcement-check",
            description="Verify JWT/session signature verification rejects 'none' algorithms and untrusted key confusion.",
            mitre_technique="T1078",
        ),
        SuggestedCheck(
            id="session-revocation-audit",
            description="Audit active privileged sessions and verify immediate token invalidation controls.",
            mitre_technique="T1078",
        ),
    ],
    "T1552": [
        SuggestedCheck(
            id="credential-scope-check",
            description="Validate whether exposed credentials remain active and enumerate attached IAM permissions.",
            mitre_technique="T1552",
        ),
        SuggestedCheck(
            id="cloudtrail-usage-audit",
            description="Inspect audit logs for unauthorized external API calls using the leaked credential.",
            mitre_technique="T1552",
        ),
    ],
    "T1530": [
        SuggestedCheck(
            id="bucket-acl-public-access-check",
            description="Verify cloud storage bucket ACLs and public-access-prevention policies block anonymous reads.",
            mitre_technique="T1530",
        ),
    ],
    "T1040": [
        SuggestedCheck(
            id="tls-cipher-suite-audit",
            description="Enumerate TLS/SSL protocol versions and cipher suites to confirm TLS 1.2+ and strong AEAD ciphers.",
            mitre_technique="T1040",
        ),
    ],
    "T1083": [
        SuggestedCheck(
            id="path-canonicalization-check",
            description="Verify file download handlers canonicalize paths and confine access inside the allowed root directory.",
            mitre_technique="T1083",
        ),
    ],
    "T1189": [
        SuggestedCheck(
            id="csp-and-cookie-flag-audit",
            description="Inspect response headers for strict Content-Security-Policy and HttpOnly/Secure/SameSite cookie flags.",
            mitre_technique="T1189",
        ),
    ],
    "T1068": [
        SuggestedCheck(
            id="cross-tenant-authz-check",
            description="Verify server-side object ownership checks enforce strict tenant isolation across API endpoints.",
            mitre_technique="T1068",
        ),
    ],
}

SSH_NEXT_CHECKS: List[SuggestedCheck] = [
    SuggestedCheck(
        id="ssh-banner-grab",
        description="Grab the SSH service banner and OpenSSH version to identify known CVE exposure.",
        mitre_technique="T1021.004",
    ),
    SuggestedCheck(
        id="ssh-brute-force",
        description="Test SSH authentication rate-limiting, key-only policy, and weak credential resistance (authorization required).",
        mitre_technique="T1110",
    ),
    SuggestedCheck(
        id="ssh-cipher-audit",
        description="Enumerate supported SSH key-exchange and encryption algorithms for deprecated ciphers.",
        mitre_technique="T1040",
    ),
]


def _extract_field(finding: Any, field_name: str, default: Any = "") -> Any:
    """Safely extract an attribute or dictionary key from a finding object."""
    if isinstance(finding, dict):
        return finding.get(field_name, default)
    return getattr(finding, field_name, default)


def _extract_technique_ids(raw_techniques: Optional[Sequence[str]]) -> List[str]:
    """Parse normalized MITRE ATT&CK technique IDs (e.g. 'T1190') from strings."""
    if not raw_techniques:
        return []
    found: List[str] = []
    seen: set[str] = set()
    for entry in raw_techniques:
        for match in MITRE_TECHNIQUE_REGEX.findall(str(entry)):
            tid = match.upper()
            if tid not in seen:
                seen.add(tid)
                found.append(tid)
    return found


def _is_ssh_finding(finding: Any) -> bool:
    """Return True when finding telemetry references an exposed SSH service or port 22."""
    title = str(_extract_field(finding, "title", "") or "").lower()
    category = str(_extract_field(finding, "category", "") or "").lower()
    component = str(_extract_field(finding, "component", "") or "").lower()
    endpoint = str(_extract_field(finding, "endpoint", "") or "").lower()
    evidence = _extract_field(finding, "evidence", {}) or {}
    evidence_str = str(evidence).lower()

    if any(tok in text for text in (title, category, component, endpoint, evidence_str) for tok in ("ssh", "openssh")):
        return True

    if re.search(r"(?:^|[:/])22(?:/tcp|\b)", endpoint):
        return True

    if isinstance(evidence, dict):
        if evidence.get("port") in (22, "22", 2222, "2222"):
            return True
        open_ports = evidence.get("open_ports")
        if isinstance(open_ports, list) and any(str(p) in ("22", "2222") for p in open_ports):
            return True

    return False


class NextCheckSuggester:
    """Suggests logical next verification checks from MITRE ATT&CK techniques."""

    def __init__(
        self,
        catalog: Optional[Dict[str, List[SuggestedCheck]]] = None,
    ) -> None:
        """Initialize the suggester with an optional custom MITRE check catalog."""
        self.catalog: Dict[str, List[SuggestedCheck]] = catalog or MITRE_NEXT_CHECK_CATALOG

    def suggest(
        self,
        finding: Any,
        mitre_techniques: Optional[Sequence[str]] = None,
    ) -> List[SuggestedCheck]:
        """Map a finding and its MITRE ATT&CK techniques to logical next checks.

        Args:
            finding: A SecurityFinding instance or raw finding dictionary.
            mitre_techniques: Optional list of MITRE ATT&CK strings or IDs.

        Returns:
            Ordered, deduplicated list of SuggestedCheck objects.
        """
        suggestions: List[SuggestedCheck] = []
        seen_ids: set[str] = set()

        def _append_unique(items: Iterable[SuggestedCheck]) -> None:
            for item in items:
                if item.id not in seen_ids:
                    seen_ids.add(item.id)
                    suggestions.append(item.model_copy())

        # 1. Service-specific high-precision checks (e.g., exposed SSH on port 22)
        if _is_ssh_finding(finding):
            _append_unique(SSH_NEXT_CHECKS)

        # 2. Explicit MITRE technique IDs passed from AI analysis or caller
        technique_ids = _extract_technique_ids(mitre_techniques)

        # 3. Derive MITRE ATT&CK technique deterministically via MITREMapper
        category = str(_extract_field(finding, "category", "") or "")
        title = str(_extract_field(finding, "title", "") or "")
        evidence = _extract_field(finding, "evidence", {}) or {}
        cve_id = _extract_field(finding, "cve_id", None)
        mapped = MITREMapper.map_finding(
            category=category,
            title=title,
            evidence=evidence if isinstance(evidence, dict) else None,
            cve_id=cve_id,
        )
        mapped_tid = str(mapped.get("technique_id", "")).upper()
        if mapped_tid and mapped_tid not in technique_ids:
            technique_ids.append(mapped_tid)

        # Infer T1110 for brute-force / rate-limit findings
        combined_text = f"{category} {title}".lower()
        if ("brute" in combined_text or "rate limit" in combined_text) and "T1110" not in technique_ids:
            technique_ids.append("T1110")

        # 4. Lookup checks for each technique (trying exact sub-technique, then parent ID)
        for tid in technique_ids:
            if tid in self.catalog:
                _append_unique(self.catalog[tid])
            parent_tid = tid.split(".", 1)[0]
            if parent_tid != tid and parent_tid in self.catalog:
                _append_unique(self.catalog[parent_tid])

        # 5. Safe baseline fallback if nothing matched
        if not suggestions:
            _append_unique(self.catalog["T1046"])

        return suggestions


_default_suggester = NextCheckSuggester()


def suggest_next_checks(
    finding: Any,
    mitre_techniques: Optional[Sequence[str]] = None,
) -> List[SuggestedCheck]:
    """Convenience function returning MITRE-mapped next checks for a finding."""
    return _default_suggester.suggest(finding, mitre_techniques=mitre_techniques)
