"""
Deterministic Baseline Security Verification Rule Catalog & Matcher.

Provides a 100% reproducible catalog of standard security verification checks
derived from OWASP WSTG, CIS Benchmarks, and NIST SP 800-115.
"""

from __future__ import annotations
import re
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field

from ai_advisory.next_check.models import (
    NextCheckType,
    SafetyRating,
    NextCheckSuggestion
)


class NextCheckRule(BaseModel):
    """A deterministic verification rule template."""
    rule_id: str
    title: str
    test_type: NextCheckType
    safety_rating: SafetyRating
    authorization_required: bool
    mitre_technique_id: Optional[str] = None
    rationale: str
    recommended_tool: str
    command_template: str
    expected_positive_indicator: str
    expected_negative_indicator: str
    categories: List[str] = Field(default_factory=list)
    ports: List[int] = Field(default_factory=list)
    keywords: List[str] = Field(default_factory=list)


# Authoritative Rule Catalog
def extract_port_from_endpoint(endpoint: str) -> Optional[int]:
    """Extract a valid TCP/UDP port (1-65535) from an endpoint string, rejecting path numbers."""
    if not endpoint:
        return None
    endpoint_clean = endpoint.strip().lower()

    # 1. Explicit port/protocol (e.g. "22/tcp", "80/udp")
    proto_match = re.search(r"\b(\d{1,5})/(?:tcp|udp)\b", endpoint_clean)
    if proto_match:
        p = int(proto_match.group(1))
        if 1 <= p <= 65535:
            return p

    # 2. URL with host:port (e.g. "https://example.com:8443/api" or "localhost:8080")
    url_port_match = re.search(r"(?:https?://[^/:\s]+|[\w.-]+):(\d{1,5})(?:[/?#\s]|$)", endpoint_clean)
    if url_port_match:
        p = int(url_port_match.group(1))
        if 1 <= p <= 65535:
            return p

    # 3. Standalone :PORT (e.g. ":6379")
    colon_port_match = re.search(r"^:(\d{1,5})$", endpoint_clean)
    if colon_port_match:
        p = int(colon_port_match.group(1))
        if 1 <= p <= 65535:
            return p

    return None


STANDARD_NEXT_CHECK_RULES: List[NextCheckRule] = [
    # 1. Redis Unauthenticated Memory Inspection
    NextCheckRule(
        rule_id="RULE-NC-REDIS-MEM",
        title="Unauthenticated Redis Memory & Role Audit",
        test_type="SAFE_ACTIVE_PROBE",
        safety_rating="LOW_IMPACT_PROBE",
        authorization_required=True,
        mitre_technique_id="T1005 - Data from Local System",
        rationale="If Redis is exposed without authentication, attackers can dump cached session tokens, user credentials, and application states.",
        recommended_tool="redis-cli",
        command_template="redis-cli -h {target_asset} -p {port} INFO",
        expected_positive_indicator="Response includes '# Server', 'redis_version:', and connected clients count without NOAUTH error.",
        expected_negative_indicator="Response returns '(error) NOAUTH Authentication required.' or connection refused.",
        categories=["REDIS", "IN-MEMORY CACHE"],
        ports=[6379, 16379],
        keywords=["redis", "memcached", "cache"]
    ),

    # 2. Redis SSH Key Injection Path Check
    NextCheckRule(
        rule_id="RULE-NC-REDIS-DIR",
        title="Redis Arbitrary File Write Boundary Check",
        test_type="CONFIGURATION_AUDIT",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1098 - Account Manipulation",
        rationale="Exposed Redis with CONFIG privileges allows writing SSH authorized_keys to disk, resulting in root host takeover.",
        recommended_tool="redis-cli",
        command_template="redis-cli -h {target_asset} -p {port} CONFIG GET dir",
        expected_positive_indicator="Returns current working directory (e.g., /var/lib/redis or /root/.ssh) confirming CONFIG privileges.",
        expected_negative_indicator="Returns '(error) ERR unknown command' or '(error) NOAUTH'.",
        categories=["REDIS", "IN-MEMORY CACHE"],
        ports=[6379, 16379],
        keywords=["redis", "config", "unauthenticated"]
    ),

    # 3. SQL Injection Privilege Level Verification
    NextCheckRule(
        rule_id="RULE-NC-SQLI-PRIV",
        title="Database Execution Privilege Enumeration",
        test_type="DEEP_EXPLOIT_VERIFICATION",
        safety_rating="POTENTIALLY_INTRUSIVE",
        authorization_required=True,
        mitre_technique_id="T1190 - Exploit Public-Facing Application",
        rationale="Determine if database connection runs as privileged superuser (sa, root, postgres, dba) with OS command execution capabilities.",
        recommended_tool="curl",
        command_template="curl -s -G '{target_url}' --data-urlencode \"{param}=1' UNION SELECT 1,current_user,version()-- -\"",
        expected_positive_indicator="Response reflects database superuser identity (e.g. 'root@localhost', 'sa') or database version strings.",
        expected_negative_indicator="HTTP 400/403 or input sanitized without database error or reflection.",
        categories=["SQL INJECTION", "INJECTION", "CWE-89"],
        keywords=["sql", "sqli", "union select", "syntax error"]
    ),

    # 4. SQL Injection Second-Order Attack Surface Audit
    NextCheckRule(
        rule_id="RULE-NC-SQLI-2ND",
        title="Second-Order SQL Injection Blast Radius Inspection",
        test_type="CONFIGURATION_AUDIT",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1078 - Valid Accounts",
        rationale="Tainted strings stored via SQLi may execute in high-privilege administrative reporting or analytics batch jobs.",
        recommended_tool="curl",
        command_template="curl -s -H 'Authorization: Bearer <TOKEN>' '{target_url}/admin/reports/audit-logs'",
        expected_positive_indicator="Administrative dashboard crashes or reflects SQL syntax error triggered by stored payload.",
        expected_negative_indicator="Audit report renders securely with escaped output.",
        categories=["SQL INJECTION", "INJECTION", "CWE-89"],
        keywords=["sql", "second-order", "sqli"]
    ),

    # 5. SSRF Cloud Metadata IMDS Inspection
    NextCheckRule(
        rule_id="RULE-NC-SSRF-IMDS",
        title="Cloud Metadata IMDSv2 Token Enforcement Audit",
        test_type="SAFE_ACTIVE_PROBE",
        safety_rating="LOW_IMPACT_PROBE",
        authorization_required=True,
        mitre_technique_id="T1552.005 - Cloud Instance Metadata API",
        rationale="Server-Side Request Forgery on cloud instances can harvest temporary IAM credentials if IMDSv1 is active.",
        recommended_tool="curl",
        command_template="curl -s -X POST '{target_url}' -d '{param}=http://169.254.169.254/latest/meta-data/iam/security-credentials/'",
        expected_positive_indicator="Response returns IAM role names or security-credentials JSON payload.",
        expected_negative_indicator="HTTP 401 Unauthorized, HTTP 404, or request blocked by internal network egress firewall.",
        categories=["SSRF", "SERVER-SIDE REQUEST FORGERY", "CWE-918"],
        keywords=["ssrf", "metadata", "169.254.169.254", "internal redirect"]
    ),

    # 6. SSRF Localhost Loopback Sweep
    NextCheckRule(
        rule_id="RULE-NC-SSRF-LOOP",
        title="Internal Microservice Loopback Reachability Probe",
        test_type="SAFE_ACTIVE_PROBE",
        safety_rating="LOW_IMPACT_PROBE",
        authorization_required=True,
        mitre_technique_id="T1046 - Network Service Discovery",
        rationale="SSRF enables scanning unauthenticated internal microservices, metrics ports (Prometheus), or debug endpoints.",
        recommended_tool="curl",
        command_template="curl -s -X POST '{target_url}' -d '{param}=http://127.0.0.1:8080/metrics'",
        expected_positive_indicator="Response preview exposes internal metrics, Prometheus scrape text, or internal server banners.",
        expected_negative_indicator="Connection refused, connection timeout, or explicit validation rejection.",
        categories=["SSRF", "SERVER-SIDE REQUEST FORGERY", "CWE-918"],
        keywords=["ssrf", "loopback", "localhost", "127.0.0.1"]
    ),

    # 7. Log4j / RCE Outbound Egress Firewall Audit
    NextCheckRule(
        rule_id="RULE-NC-LOG4J-EGRESS",
        title="Outbound Network Egress Filtering & LDAP Isolation Audit",
        test_type="EGRESS_ISOLATION_TEST",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1071.004 - DNS",
        rationale="Log4j JNDI exploits require outbound network egress to attacker-controlled LDAP/RMI servers. Egress filtering neutralizes exploitation.",
        recommended_tool="dig",
        command_template="dig +short egress-canary.internal.dns @1.1.1.1",
        expected_positive_indicator="Host allows unrestricted outbound UDP/TCP egress on ports 53/389/1099/443.",
        expected_negative_indicator="Outbound traffic dropped by security group or network ACL, preventing JNDI callback.",
        categories=["CVE", "REMOTE CODE EXECUTION", "RCE", "LOG4J"],
        keywords=["log4j", "jndi", "cve-2021-44228", "ldap", "rmi"]
    ),

    # 8. Log4j / RCE Host IAM Instance Profile Audit
    NextCheckRule(
        rule_id="RULE-NC-LOG4J-IAM",
        title="Host IAM Role & Instance Profile Privilege Audit",
        test_type="IAM_PRIVILEGE_AUDIT",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1068 - Exploitation for Privilege Escalation",
        rationale="If Log4j executes code on this host, what cloud privileges does the attacker inherit from the EC2/GCE instance profile?",
        recommended_tool="aws",
        command_template="aws ec2 describe-iam-instance-profile-associations --filters Name=instance-id,Values={target_asset}",
        expected_positive_indicator="Attached IAM role contains overly permissive policies (e.g. AdministratorAccess, s3:*, iam:*).",
        expected_negative_indicator="Role is strictly scoped to least-privilege operational policies.",
        categories=["CVE", "REMOTE CODE EXECUTION", "RCE", "LOG4J"],
        keywords=["log4j", "iam", "cloud", "instance profile"]
    ),

    # 9. Cloud Secret Leak Scope & Validity Check
    NextCheckRule(
        rule_id="RULE-NC-AWS-IDENTITY",
        title="Cloud Credential Identity & Scope Verification",
        test_type="IAM_PRIVILEGE_AUDIT",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1552.001 - Credentials in Files",
        rationale="Verify whether leaked AWS credentials are active and identify the specific account, user, and assumed role.",
        recommended_tool="aws",
        command_template="aws sts get-caller-identity --output json",
        expected_positive_indicator="Returns JSON with UserId, Account ID, and Arn indicating active, unrevoked credentials.",
        expected_negative_indicator="Returns 'InvalidClientTokenId' or 'SignatureDoesNotMatch' indicating revoked or dummy key.",
        categories=["SECRET LEAK", "CREDENTIALS", "AWS"],
        keywords=["secret", "aws", "access key", "akiai", "gitleaks"]
    ),

    # 10. Cloud Secret Audit Trail Inspection
    NextCheckRule(
        rule_id="RULE-NC-AWS-AUDIT",
        title="CloudTrail Anomalous Activity Audit",
        test_type="CONFIGURATION_AUDIT",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1078.004 - Cloud Accounts",
        rationale="Check if the compromised key was used from unauthorized external IP addresses within the past 14 days.",
        recommended_tool="aws",
        command_template="aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue={access_key} --max-results 10",
        expected_positive_indicator="Events show API calls originating from unrecognized external IP addresses or countries.",
        expected_negative_indicator="Zero events or all events match verified internal CI/CD runner IP addresses.",
        categories=["SECRET LEAK", "CREDENTIALS", "AWS"],
        keywords=["secret", "cloudtrail", "access_key", "audit"]
    ),

    # 11. IDOR / BOLA Cross-Tenant Boundary Test
    NextCheckRule(
        rule_id="RULE-NC-IDOR-TENANT",
        title="Cross-Tenant Authorization Boundary Probe",
        test_type="SAFE_ACTIVE_PROBE",
        safety_rating="LOW_IMPACT_PROBE",
        authorization_required=True,
        mitre_technique_id="T1530 - Data from Cloud Storage Object",
        rationale="Verify if authenticated session from Tenant A can retrieve invoices or customer records belonging to Tenant B.",
        recommended_tool="curl",
        command_template="curl -s -H 'Authorization: Bearer <TOKEN_TENANT_A>' '{target_url}'",
        expected_positive_indicator="HTTP 200 OK returning Tenant B data payload, confirming lack of server-side object authorization.",
        expected_negative_indicator="HTTP 403 Forbidden or HTTP 404 Not Found enforcing multi-tenant isolation.",
        categories=["IDOR/BOLA", "BROKEN OBJECT LEVEL AUTHORIZATION", "CWE-639", "AUTHORIZATION"],
        keywords=["idor", "bola", "invoice", "tenant", "authorization"]
    ),

    # 12. IDOR Sequential Parameter Enumeration
    NextCheckRule(
        rule_id="RULE-NC-IDOR-INT",
        title="Sequential Object Identifier Predictability Test",
        test_type="SAFE_ACTIVE_PROBE",
        safety_rating="LOW_IMPACT_PROBE",
        authorization_required=True,
        mitre_technique_id="T1083 - File and Directory Discovery",
        rationale="If endpoints use auto-incrementing integer IDs instead of UUIDv4, attackers can scrape entire customer databases.",
        recommended_tool="curl",
        command_template="curl -s -H 'Authorization: Bearer <TOKEN>' '{target_base_url}/{id_minus_1}'",
        expected_positive_indicator="HTTP 200 OK with valid record data, confirming sequential integer enumeration vulnerability.",
        expected_negative_indicator="HTTP 403 Forbidden or 404, or endpoint uses randomized GUID/UUID.",
        categories=["IDOR/BOLA", "BROKEN OBJECT LEVEL AUTHORIZATION", "CWE-639", "AUTHORIZATION"],
        keywords=["idor", "sequential", "integer id", "increment"]
    ),

    # 13. Deprecated SSH Cipher Enumeration
    NextCheckRule(
        rule_id="RULE-NC-SSH-CIPHER",
        title="SSH Cryptographic Cipher Suite & Algorithm Audit",
        test_type="PASSIVE_INSPECTION",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1040 - Network Sniffing",
        rationale="Identify deprecated SSH ciphers (3DES, RC4, CBC mode) vulnerable to Terrapin (CVE-2023-48795) or plaintext recovery.",
        recommended_tool="nmap",
        command_template="nmap -p {port} --script ssh2-enum-algos {target_asset}",
        expected_positive_indicator="Scan output lists 'arcfour', '3des-cbc', or vulnerable chacha20-poly1305@openssh.com algorithms.",
        expected_negative_indicator="Only modern AES-GCM and Curve25519 algorithms offered by server.",
        categories=["SSH", "CRYPTOGRAPHY", "EXPOSED SERVICES"],
        ports=[22, 2222],
        keywords=["ssh", "openssh", "terrapin", "ssh2"]
    ),

    # 13b. SSH Banner Grab
    NextCheckRule(
        rule_id="RULE-NC-SSH-BANNER",
        title="ssh-banner-grab: SSH Service Banner & Version Check",
        test_type="PASSIVE_INSPECTION",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1021.004 - Remote Services: SSH",
        rationale="Capture the exposed SSH protocol banner to identify outdated OpenSSH builds vulnerable to remote exploitation.",
        recommended_tool="nmap",
        command_template="nmap -sV -p {port} --script banner {target_asset}",
        expected_positive_indicator="SSH banner exposes unpatched or legacy OpenSSH version string.",
        expected_negative_indicator="Port filtered or running patched OpenSSH release.",
        categories=["SSH", "EXPOSED SERVICES"],
        ports=[22, 2222],
        keywords=["ssh", "openssh", "sshd"]
    ),

    # 13c. SSH Brute-Force & Lockout Verification
    NextCheckRule(
        rule_id="RULE-NC-SSH-BRUTE",
        title="ssh-brute-force: SSH Auth Rate-Limit & Credential Audit",
        test_type="DEEP_EXPLOIT_VERIFICATION",
        safety_rating="POTENTIALLY_INTRUSIVE",
        authorization_required=True,
        mitre_technique_id="T1110 - Brute Force",
        rationale="Verify whether exposed SSH enforces key-only authentication, fail2ban throttling, and rejects default credentials.",
        recommended_tool="ssh",
        command_template="ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p {port} testuser@{target_asset}",
        expected_positive_indicator="Server accepts password authentication without throttling or lockout.",
        expected_negative_indicator="Server responds with 'Permission denied (publickey).' or throttles repeated attempts.",
        categories=["SSH", "EXPOSED SERVICES", "BRUTE FORCE"],
        ports=[22, 2222],
        keywords=["ssh", "openssh", "sshd", "brute"]
    ),

    # 14. TLS / SSL Cipher Suite & Protocol Audit
    NextCheckRule(
        rule_id="RULE-NC-TLS-CIPHER",
        title="TLS / SSL Cryptographic Protocol & Cipher Suite Audit",
        test_type="PASSIVE_INSPECTION",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1040 - Network Sniffing",
        rationale="Enumerate supported TLS protocols and ciphers to detect deprecated TLS 1.0/1.1 or weak ciphers (RC4, 3DES, CBC mode).",
        recommended_tool="nmap",
        command_template="nmap -p {port} --script ssl-enum-ciphers {target_asset}",
        expected_positive_indicator="Scan output lists weak ciphers or outdated TLS 1.0/1.1 protocols with low grades.",
        expected_negative_indicator="Only TLS 1.2 and TLS 1.3 supported with strong modern cipher suites.",
        categories=["SSL/TLS ISSUES", "CRYPTOGRAPHY", "TLS", "SSL"],
        ports=[443, 8443],
        keywords=["tls", "ssl", "cipher", "cert", "certificate", "https"]
    ),

    # 15. Stored XSS Session & Cookie Header Audit
    NextCheckRule(
        rule_id="RULE-NC-XSS-COOKIES",
        title="Session Cookie Protection & CSP Defense Audit",
        test_type="PASSIVE_INSPECTION",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1539 - Steal Web Session Cookie",
        rationale="If XSS is present, missing HttpOnly flag permits JavaScript cookie theft, while missing CSP permits arbitrary script execution.",
        recommended_tool="curl",
        command_template="curl -s -I '{target_url}'",
        expected_positive_indicator="'Set-Cookie' header lacks 'HttpOnly' or 'Secure', or Content-Security-Policy header is absent.",
        expected_negative_indicator="'HttpOnly; Secure; SameSite=Strict' present and strict CSP policy enforced.",
        categories=["XSS", "CROSS-SITE SCRIPTING", "CWE-79"],
        keywords=["xss", "stored xss", "reflected", "script", "cookie", "csp"]
    ),

    # 16. Directory Traversal Root Boundary Test
    NextCheckRule(
        rule_id="RULE-NC-TRAVERSAL-PATH",
        title="Filesystem Root Boundary Traversal Probe",
        test_type="DEEP_EXPLOIT_VERIFICATION",
        safety_rating="POTENTIALLY_INTRUSIVE",
        authorization_required=True,
        mitre_technique_id="T1083 - File and Directory Discovery",
        rationale="Verify if path traversal allows escaping the web root and accessing non-sensitive baseline OS release files.",
        recommended_tool="curl",
        command_template="curl -s '{target_base_url}?file=../../../../../../etc/issue'",
        expected_positive_indicator="Response includes OS banner text (e.g. 'Ubuntu 22.04', 'Debian GNU/Linux') confirming filesystem escape.",
        expected_negative_indicator="HTTP 400 Bad Request, 403 Forbidden, or path safely clamped to web document root.",
        categories=["PATH TRAVERSAL", "DIRECTORY TRAVERSAL", "CWE-22"],
        keywords=["traversal", "path", "etc/passwd", "lfi"]
    ),

    # 17. Generic Service Baseline Security Scan (Fallback)
    NextCheckRule(
        rule_id="RULE-NC-GENERIC-SERVICE",
        title="Asset Service Baseline & Attack Surface Scan",
        test_type="PASSIVE_INSPECTION",
        safety_rating="SAFE_READ_ONLY",
        authorization_required=False,
        mitre_technique_id="T1046 - Network Service Discovery",
        rationale="Establish baseline open ports, service banners, and TLS configurations for target asset.",
        recommended_tool="nmap",
        command_template="nmap -sV -Pn -p {port} --script banner,ssl-cert {target_asset}",
        expected_positive_indicator="Nmap output reveals open listening services, software versions, and known script vulnerabilities.",
        expected_negative_indicator="All unneeded ports closed or filtered by perimeter firewall.",
        categories=["GENERIC", "NETWORK", "BASELINE"],
        keywords=[]
    )
]


class NextCheckRuleEngine:
    """
    Deterministic rule engine matching finding context against the verification rule catalog.
    Guarantees 100% reproducible baseline security verification procedures.
    """

    def __init__(self, rules: Optional[List[NextCheckRule]] = None) -> None:
        """Initialize rule engine with custom rules or STANDARD_NEXT_CHECK_RULES."""
        self.rules = rules or STANDARD_NEXT_CHECK_RULES

    def match_rules_for_finding(self, finding: Any) -> List[NextCheckRule]:
        """
        Evaluate finding attributes against rule catalog.
        Returns ordered list of matched NextCheckRule objects.
        """
        matched: List[NextCheckRule] = []

        def _get(f: str, d: Any = "") -> Any:
            """Safely retrieve attribute or key from a finding object."""
            if isinstance(finding, dict):
                return finding.get(f, d)
            return getattr(finding, f, d)

        category = str(_get("category", "") or "")
        cat_upper = category.upper().strip()

        title = str(_get("title", "") or "")
        title_lower = title.lower().strip()

        component = str(_get("component", "") or "")
        comp_lower = component.lower().strip()

        cve_id = str(_get("cve_id", "") or "")
        cve_upper = cve_id.upper().strip()

        endpoint = str(_get("endpoint", "") or "")
        endpoint_lower = endpoint.lower().strip()

        # Extract open ports from evidence if present
        evidence = _get("evidence", {}) or {}
        evidence_str = str(evidence).lower()
        ports: List[int] = []
        if isinstance(evidence, dict):
            if "open_ports" in evidence and isinstance(evidence["open_ports"], list):
                ports.extend([int(p) for p in evidence["open_ports"] if str(p).isdigit()])
            if "port" in evidence and str(evidence["port"]).isdigit():
                ports.append(int(evidence["port"]))
        # Also extract port from endpoint using extract_port_from_endpoint
        ep_port = extract_port_from_endpoint(endpoint)
        if ep_port is not None:
            ports.append(ep_port)

        for rule in self.rules:
            if rule.rule_id == "RULE-NC-GENERIC-SERVICE":
                continue  # reserve fallback

            # Guard Redis rules so they are only selected when Redis-specific evidence is present
            if rule.rule_id.startswith("RULE-NC-REDIS"):
                has_redis = (
                    "redis" in cat_upper.lower()
                    or "redis" in title_lower
                    or "redis" in comp_lower
                    or "redis" in endpoint_lower
                    or "redis" in evidence_str
                    or any(p in (6379, 16379) for p in ports)
                )
                if not has_redis:
                    continue

            score = 0

            # 1. Category Matching (only match when non-empty)
            if cat_upper:
                for cat in rule.categories:
                    cat_clean = cat.strip().upper()
                    if cat_clean and (cat_clean in cat_upper or cat_upper in cat_clean):
                        score += 3
                        break

            # 2. Port Matching
            if rule.ports and any(p in rule.ports for p in ports):
                score += 4

            # 3. Keyword Matching across Title, Component, Endpoint, Evidence, CVE
            for kw in rule.keywords:
                kw_clean = kw.strip().lower()
                if not kw_clean:
                    continue
                if (
                    kw_clean in title_lower
                    or kw_clean in comp_lower
                    or kw_clean in endpoint_lower
                    or kw_clean in evidence_str
                    or kw_clean in cve_upper.lower()
                ):
                    score += 2

            if score >= 3:
                matched.append(rule)

        # If no specific rule matched, provide the generic baseline scan rule
        if not matched:
            fallback = next((r for r in self.rules if r.rule_id == "RULE-NC-GENERIC-SERVICE"), None)
            if fallback:
                matched.append(fallback)

        return matched

    def get_all_rules(self) -> List[NextCheckRule]:
        """Return the complete rule catalog."""
        return self.rules

