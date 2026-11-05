from __future__ import annotations
from typing import Dict, Any, Tuple, Optional
from ..models import AttackStage


class MITREMapper:
    """
    Deterministic mapper aligning security findings with MITRE ATT&CK Enterprise Matrix
    techniques, tactics, prerequisites, and attacker capabilities.
    """

    MAPPINGS: Dict[str, Dict[str, Any]] = {
        "CVE": {
            "default": {
                "stage": "INITIAL_ACCESS",
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application",
                "prerequisites": "Public or routable network access to the vulnerable component",
                "attacker_gain": "Arbitrary code execution or unauthorized server command execution",
            },
            "log4j": {
                "stage": "INITIAL_ACCESS",
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application",
                "prerequisites": "Network ingress capable of delivering crafted JNDI/LDAP lookup strings",
                "attacker_gain": "Remote shell foothold and host execution privileges on backend host",
            },
            "weak_ciphers": {
                "stage": "RECONNAISSANCE",
                "technique_id": "T1040",
                "technique_name": "Network Sniffing",
                "prerequisites": "Adversary position capable of intercepting transit traffic",
                "attacker_gain": "Potential decryption of session cookies or credentials in transit",
            }
        },
        "RCE": {
            "default": {
                "stage": "EXECUTION",
                "technique_id": "T1059",
                "technique_name": "Command and Scripting Interpreter",
                "prerequisites": "Vulnerable parameter or service accepting unsanitized system commands",
                "attacker_gain": "Operating system command execution and shell spawn capability",
            }
        },
        "SSRF": {
            "default": {
                "stage": "LATERAL_MOVEMENT",
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application: SSRF",
                "prerequisites": "Ability to inject target URLs into outbound webhook or export services",
                "attacker_gain": "Ability to probe internal VPC subnets and query cloud metadata services",
            }
        },
        "SQL INJECTION": {
            "default": {
                "stage": "INITIAL_ACCESS",
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application: SQLi",
                "prerequisites": "Endpoint accepting unescaped database queries",
                "attacker_gain": "Direct database read/write access and potential data exfiltration",
            }
        },
        "IDOR/BOLA": {
            "default": {
                "stage": "PRIVILEGE_ESCALATION",
                "technique_id": "T1068",
                "technique_name": "Exploitation for Privilege Escalation",
                "prerequisites": "Valid authenticated session with arbitrary object ID tampering",
                "attacker_gain": "Access to cross-tenant private records, invoices, or personal data",
            }
        },
        "BROKEN AUTHENTICATION": {
            "default": {
                "stage": "CREDENTIAL_ACCESS",
                "technique_id": "T1078",
                "technique_name": "Valid Accounts: Default or Weak Credentials",
                "prerequisites": "Public endpoint lacking rate limiting or MFA enforcement",
                "attacker_gain": "Session hijacking, brute-force access, or administrative takeover",
            }
        },
        "SECRET LEAK": {
            "default": {
                "stage": "CREDENTIAL_ACCESS",
                "technique_id": "T1552",
                "technique_name": "Unsecured Credentials",
                "prerequisites": "Access to public repositories, exposed logs, or client-side assets",
                "attacker_gain": "High-privilege API tokens, private keys, or infrastructure passwords",
            }
        },
        "EXPOSED SERVICES": {
            "default": {
                "stage": "LATERAL_MOVEMENT",
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery & Abuse",
                "prerequisites": "Network routability to unauthenticated internal port (e.g. 6379, 2375)",
                "attacker_gain": "Access to in-memory caches, container daemon, or direct host pivoting",
            }
        },
        "SECURITY MISCONFIGURATION": {
            "default": {
                "stage": "COLLECTION",
                "technique_id": "T1530",
                "technique_name": "Data from Cloud Storage",
                "prerequisites": "Publicly readable object bucket or permissive ACL policy",
                "attacker_gain": "Unauthenticated bulk download of sensitive exports, telemetry, or source code",
            }
        },
        "XSS": {
            "default": {
                "stage": "INITIAL_ACCESS",
                "technique_id": "T1189",
                "technique_name": "Drive-by Compromise: Stored XSS",
                "prerequisites": "Target user browsing authenticated web application profile page",
                "attacker_gain": "Session token theft and browser context exploitation",
            }
        },
        "PATH TRAVERSAL": {
            "default": {
                "stage": "COLLECTION",
                "technique_id": "T1083",
                "technique_name": "File and Directory Discovery",
                "prerequisites": "File download endpoint lacking path sanitization (e.g. ../../)",
                "attacker_gain": "Arbitrary read access to server config files, /etc/passwd, and credentials",
            }
        },
    }

    @classmethod
    def map_finding(
        cls,
        category: str,
        title: str = "",
        evidence: Optional[Dict[str, Any]] = None,
        cve_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Map a finding's attributes to a Cyber Kill Chain stage and MITRE technique.
        """
        cat_upper = category.strip().upper()
        title_lower = title.strip().lower()
        evidence_str = str(evidence or {}).lower()

        # Check CVE sub-types
        if "CVE" in cat_upper:
            if "log4j" in title_lower or "cve-2021-44228" in (cve_id or "").lower() or "jndi" in evidence_str:
                return dict(cls.MAPPINGS["CVE"]["log4j"])
            elif "cve-2016-2183" in (cve_id or "").lower() or "sweet32" in title_lower or "cipher" in title_lower:
                return dict(cls.MAPPINGS["CVE"]["weak_ciphers"])
            return dict(cls.MAPPINGS["CVE"]["default"])

        # Check explicit category table
        for key, config in cls.MAPPINGS.items():
            if key in cat_upper or key in title_lower.upper():
                return dict(config["default"])

        # Fallback for unrecognized categories
        if "secret" in title_lower or "token" in title_lower or "key" in title_lower:
            return dict(cls.MAPPINGS["SECRET LEAK"]["default"])
        if "rce" in title_lower or "execution" in title_lower:
            return dict(cls.MAPPINGS["RCE"]["default"])
        if "traversal" in title_lower:
            return dict(cls.MAPPINGS["PATH TRAVERSAL"]["default"])

        return {
            "stage": "INITIAL_ACCESS",
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "prerequisites": "Network access to vulnerable endpoint",
            "attacker_gain": "Unauthorized interaction with application logic",
        }

