from __future__ import annotations
from typing import List, Dict, Any, Optional, Literal
from pydantic import BaseModel, Field
from datetime import datetime, timezone

NextCheckType = Literal[
    "PASSIVE_INSPECTION",
    "CONFIGURATION_AUDIT",
    "SAFE_ACTIVE_PROBE",
    "DEEP_EXPLOIT_VERIFICATION",
    "EGRESS_ISOLATION_TEST",
    "IAM_PRIVILEGE_AUDIT",
    "LATERAL_SURFACE_PROBE"
]

SafetyRating = Literal[
    "SAFE_READ_ONLY",          # 0 risk (passive headers, configs, TLS handshake)
    "LOW_IMPACT_PROBE",        # Low risk (single benign query, identity check)
    "POTENTIALLY_INTRUSIVE"    # Medium/High risk (requires pentest authorization & maintenance window)
]


class NextCheckSuggestion(BaseModel):
    """An individual advisory verification check tailored to a finding and asset."""
    check_id: str = Field(..., description="Unique check identifier, e.g. NC-REDIS-01")
    title: str = Field(..., description="Short descriptive title of the verification test")
    test_type: NextCheckType = Field(..., description="Classification of verification test")
    safety_rating: SafetyRating = Field(..., description="Safety and risk tier of this check")
    authorization_required: bool = Field(..., description="Whether human authorization is mandatory before running")
    prerequisite_finding_id: str = Field(..., description="Triggering finding ID (e.g. SEC-001)")
    target_asset: str = Field(..., description="Asset host, IP, or container target")
    target_endpoint: Optional[str] = Field(None, description="Specific target URL, endpoint, or port")
    mitre_technique_id: Optional[str] = Field(None, description="Associated MITRE ATT&CK technique")
    rationale: str = Field(..., description="Why this verification check is recommended")
    recommended_tool: str = Field(..., description="Tool or utility (e.g. curl, nmap, aws-cli, openssl)")
    command_template: str = Field(..., description="Safe, non-destructive CLI command template")
    expected_positive_indicator: str = Field(..., description="Telemetry signal confirming presence of vulnerability")
    expected_negative_indicator: str = Field(..., description="Telemetry signal confirming existing controls block attack")


class FindingNextCheckPlan(BaseModel):
    """Prioritized verification plan tailored for a single security finding."""
    finding_id: str = Field(..., description="Finding identifier")
    finding_title: str = Field(..., description="Title of the finding")
    finding_severity: str = Field(..., description="Severity level of the finding")
    asset: str = Field(..., description="Target asset")
    total_checks: int = Field(0, description="Total number of suggested verification checks")
    safe_checks_count: int = Field(0, description="Count of SAFE_READ_ONLY checks")
    low_impact_count: int = Field(0, description="Count of LOW_IMPACT_PROBE checks")
    intrusive_checks_count: int = Field(0, description="Count of POTENTIALLY_INTRUSIVE checks requiring sign-off")
    executive_rationale: str = Field(..., description="CISO/Lead Pentester overview of why these next-checks are required")
    suggestions: List[NextCheckSuggestion] = Field(default_factory=list, description="Ordered list of recommended checks")


class BatchNextCheckReport(BaseModel):
    """Global verification playbook aggregating next-checks across all findings in queue."""
    total_findings_evaluated: int = Field(..., description="Number of findings analyzed")
    total_checks_generated: int = Field(..., description="Total verification checks recommended")
    safe_read_only_count: int = Field(0, description="Total safe read-only checks across all findings")
    low_impact_count: int = Field(0, description="Total low-impact probes across all findings")
    intrusive_count: int = Field(0, description="Total intrusive checks requiring explicit human authorization")
    plans: List[FindingNextCheckPlan] = Field(default_factory=list, description="Next-check plans per finding")
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

