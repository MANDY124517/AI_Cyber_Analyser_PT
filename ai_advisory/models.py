"""Domain data models and enumerations for the AI Advisory platform."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class Priority(str, Enum):
    """Triage priority levels ordered from highest urgency (P0) to lowest (P3)."""

    P0 = "P0 - Critical"
    P1 = "P1 - High"
    P2 = "P2 - Medium"
    P3 = "P3 - Low"

    def __str__(self) -> str:
        """Return the human-readable priority value for string formatting."""
        return self.value

    @property
    def display_name(self) -> str:
        """Return the human-readable triage priority label."""
        return PRIORITY_DISPLAY_MAP[self]

    @property
    def tier_label(self) -> str:
        """Return the enterprise SSVC priority tier label."""
        return PRIORITY_TIER_MAP[self]

    @property
    def rank(self) -> int:
        """Return ascending urgency index (0 = P0 highest, 3 = P3 lowest)."""
        return PRIORITY_RANK_MAP[self]

    @property
    def sort_weight(self) -> int:
        """Return descending sort weight (4 = P0 highest, 1 = P3 lowest)."""
        return PRIORITY_SORT_WEIGHT[self]

    @property
    def severity_rank(self) -> int:
        """Return severity-comparable rank (5 = Critical/P0 down to 2 = Low/P3)."""
        return 5 - self.rank

    def __lt__(self, other: object) -> bool:
        """Order priorities by urgency so P0 < P1 < P2 < P3."""
        if isinstance(other, Priority):
            return self.rank < other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        """Order priorities by urgency so P0 <= P1 <= P2 <= P3."""
        if isinstance(other, Priority):
            return self.rank <= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        """Order priorities by urgency so P3 > P2 > P1 > P0."""
        if isinstance(other, Priority):
            return self.rank > other.rank
        return NotImplemented

    def __ge__(self, other: object) -> bool:
        """Order priorities by urgency so P3 >= P2 >= P1 >= P0."""
        if isinstance(other, Priority):
            return self.rank >= other.rank
        return NotImplemented

    @classmethod
    def from_str(cls, raw: Any, default: Optional[Priority] = None) -> Priority:
        """Parse a Priority member from an arbitrary string or Priority value."""
        if isinstance(raw, cls):
            return raw
        fallback = default if default is not None else cls.P2
        if raw is None:
            return fallback
        text = str(raw).strip().upper()
        if "P0" in text or "CRITICAL" in text or "IMMEDIATE" in text:
            return cls.P0
        if "P1" in text or "HIGH" in text:
            return cls.P1
        if "P2" in text or "MED" in text or "SCHEDULED" in text:
            return cls.P2
        if "P3" in text or "LOW" in text or "INFO" in text:
            return cls.P3
        return fallback


PRIORITY_DISPLAY_MAP: Dict[Priority, str] = {
    Priority.P0: "P0 - Critical",
    Priority.P1: "P1 - High",
    Priority.P2: "P2 - Medium",
    Priority.P3: "P3 - Low",
}

PRIORITY_TIER_MAP: Dict[Priority, str] = {
    Priority.P0: "P0 - Immediate Action Required",
    Priority.P1: "P1 - High Priority Patch",
    Priority.P2: "P2 - Scheduled Sprint Fix",
    Priority.P3: "P3 - Informational / Risk Accepted",
}

PRIORITY_RANK_MAP: Dict[Priority, int] = {
    Priority.P0: 0,
    Priority.P1: 1,
    Priority.P2: 2,
    Priority.P3: 3,
}

PRIORITY_SORT_WEIGHT: Dict[Priority, int] = {
    Priority.P0: 4,
    Priority.P1: 3,
    Priority.P2: 2,
    Priority.P3: 1,
}


class ThreatIntelData(BaseModel):
    """Real-world threat intelligence signals for a specific vulnerability/CVE."""
    cve_id: Optional[str] = Field(None, description="CVE identifier (e.g., CVE-2021-44228)")
    epss_score: Optional[float] = Field(None, ge=0.0, le=1.0, description="EPSS 30-day exploit probability (0.0 - 1.0)")
    epss_percentile: Optional[float] = Field(None, ge=0.0, le=1.0, description="EPSS percentile relative to all CVEs")
    cisa_kev_listed: bool = Field(False, description="Whether vulnerability is listed in CISA KEV catalog")
    cisa_date_added: Optional[str] = Field(None, description="Date CISA added finding to KEV")
    cisa_due_date: Optional[str] = Field(None, description="Federal compliance due date for remediation")
    cisa_vulnerability_name: Optional[str] = Field(None, description="Vulnerability name per CISA KEV catalog")
    known_ransomware_campaign: bool = Field(False, description="Known active use in ransomware campaigns")
    intel_source: str = Field("FIRST.org EPSS + CISA KEV", description="Threat intelligence provider")
    query_status: Literal["LIVE_API", "OFFLINE_CACHE", "NOT_APPLICABLE", "API_ERROR"] = Field(
        "LIVE_API", description="Status of the intelligence lookup"
    )
    queried_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AssetContext(BaseModel):
    """Contextual business and infrastructure posture of the affected asset."""
    asset_id: str = Field(..., description="Target hostname, IP, container, or service")
    environment: Literal["production", "staging", "development"] = Field(
        "production", description="Environment tier"
    )
    internet_facing: bool = Field(
        True, description="Whether the asset is directly exposed to the public internet"
    )
    business_criticality: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = Field(
        "HIGH", description="Asset importance to business operations"
    )
    data_classification: Literal["RESTRICTED_PII", "CONFIDENTIAL", "INTERNAL", "PUBLIC"] = Field(
        "CONFIDENTIAL", description="Sensitivity of data processed or stored"
    )


class PrioritizationResult(BaseModel):
    """Deterministic, auditable prioritization score based on CVSS + EPSS + KEV + Asset Context."""
    priority_tier: Literal[
        "P0 - Immediate Action Required",
        "P1 - High Priority Patch",
        "P2 - Scheduled Sprint Fix",
        "P3 - Informational / Risk Accepted"
    ] = Field(..., description="Standardized triage priority band")
    composite_risk_score: float = Field(
        ..., ge=0.0, le=100.0, description="Deterministic risk score out of 100"
    )
    ssvc_decision: Literal["ACT", "ATTEND", "TRACK_STAR", "TRACK"] = Field(
        ..., description="CISA Stakeholder-Specific Vulnerability Categorization status"
    )
    remediation_sla_hours: int = Field(
        ..., description="Recommended remediation SLA in hours"
    )
    cvss_score: Optional[float] = Field(None, description="Base CVSS score (0.0 - 10.0)")
    epss_score: Optional[float] = Field(None, description="EPSS probability (0.0 - 1.0)")
    cisa_kev_listed: bool = Field(False, description="CISA KEV weaponization flag")
    scoring_breakdown: Dict[str, Any] = Field(
        default_factory=dict, description="Detailed mathematical weights and factor sub-scores"
    )
    decision_rationale: str = Field(
        ..., description="Deterministic audit rationale explaining the calculated priority"
    )

    @property
    def priority(self) -> Priority:
        """Return the Priority enum corresponding to priority_tier."""
        return Priority.from_str(self.priority_tier)


class AdvisoryNarrative(BaseModel):
    """Schema-constrained AI narrative explaining the prioritization to stakeholders."""
    executive_headline: str = Field(
        ..., description="Punchy, non-technical headline for leadership (CISO / Engineering VP)"
    )
    prioritization_justification: str = Field(
        ..., description="Plain-language justification citing EPSS %, KEV, and asset exposure"
    )
    exploitability_assessment: str = Field(
        ..., description="Contrast between theoretical severity (CVSS) and proven real-world threat"
    )
    asset_exposure_context: str = Field(
        ..., description="How asset environment and internet exposure influenced the rating"
    )
    action_recommendation: str = Field(
        ..., description="Direct guidance on whether to drop everything or schedule for normal sprint"
    )


class AdvisoryFindingReport(BaseModel):
    """Full advisory record combining raw finding, live intel, deterministic score, and AI narrative."""
    finding_id: str
    title: str
    category: str
    severity: str
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    asset: str
    threat_intel: ThreatIntelData
    asset_context: AssetContext
    prioritization: PrioritizationResult
    narrative: Optional[AdvisoryNarrative] = None
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AdvisoryBatchReport(BaseModel):
    """Aggregated advisory report for an entire scan or inventory batch."""
    report_title: str = "AI Advisory Threat Intelligence & Risk Prioritization Report"
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_findings: int
    p0_immediate_count: int
    p1_high_count: int
    p2_medium_count: int
    p3_low_count: int
    cisa_kev_active_count: int
    high_epss_count: int
    findings: List[AdvisoryFindingReport]


# ============================================================================
# Phase 3 / Milestone 1: Finding Correlation & Deduplication Models
# ============================================================================

class RootCauseType(str):
    SHARED_VULNERABLE_PACKAGE = "SHARED_VULNERABLE_PACKAGE"
    SHARED_INFRASTRUCTURE_MISCONFIG = "SHARED_INFRASTRUCTURE_MISCONFIG"
    SHARED_CODEBASE_FLAW = "SHARED_CODEBASE_FLAW"
    COMMON_EXPOSED_SERVICE = "COMMON_EXPOSED_SERVICE"
    SYSTEMIC_VULNERABILITY_PATTERN = "SYSTEMIC_VULNERABILITY_PATTERN"


class CorrelationNarrative(BaseModel):
    """Schema-constrained AI narrative for a finding cluster."""
    root_cause_summary: str = Field(..., description="Plain-language explanation of the core shared defect")
    shared_mechanism: str = Field(..., description="Underlying library, base image, or misconfiguration driving the flaw")
    blast_radius_summary: str = Field(..., description="Deduplicated impact scope across assets and environments")
    unified_remediation_strategy: str = Field(..., description="Singular fix strategy addressing all instances at once")
    priority_guidance: str = Field(..., description="Actionable recommendation for engineering triage and SLAs")


class CorrelationCluster(BaseModel):
    """Deterministic cluster of correlated findings sharing a root cause."""
    cluster_id: str = Field(..., description="Unique cluster ID (e.g. CORR-001)")
    title: str = Field(..., description="Descriptive human-readable cluster title")
    root_cause_type: Literal[
        "SHARED_VULNERABLE_PACKAGE",
        "SHARED_INFRASTRUCTURE_MISCONFIG",
        "SHARED_CODEBASE_FLAW",
        "COMMON_EXPOSED_SERVICE",
        "SYSTEMIC_VULNERABILITY_PATTERN"
    ] = Field(..., description="Categorical root cause taxonomy")
    cve_id: Optional[str] = Field(None, description="Shared CVE identifier if applicable")
    cwe_id: Optional[str] = Field(None, description="Shared CWE or category type")
    affected_component: Optional[str] = Field(None, description="Shared package, library, or component")
    finding_ids: List[str] = Field(default_factory=list, description="IDs of constituent findings")
    total_findings: int = Field(..., description="Number of findings grouped in this cluster")
    affected_assets: List[str] = Field(default_factory=list, description="Deduplicated list of affected assets")
    max_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"] = Field(
        ..., description="Highest severity among member findings"
    )
    max_composite_risk: float = Field(..., description="Highest deterministic composite risk score in cluster")
    highest_ssvc_decision: Literal["ACT", "ATTEND", "TRACK_STAR", "TRACK"] = Field(
        ..., description="Most critical SSVC decision state among members"
    )
    narrative: Optional[CorrelationNarrative] = Field(None, description="Grounded AI root-cause narrative")


class CorrelationReport(BaseModel):
    """Complete correlation and deduplication report."""
    report_title: str = "Finding Correlation & Root-Cause Deduplication Report"
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_raw_findings: int = Field(..., description="Raw count of input findings")
    total_clusters: int = Field(..., description="Deduplicated count of root-cause clusters")
    noise_reduction_percentage: float = Field(
        ..., description="Percentage reduction in triage alerts: 100 * (1 - clusters/raw)"
    )
    clusters: List[CorrelationCluster] = Field(default_factory=list, description="Deduplicated root-cause clusters")



# ============================================================================
# MILESTONE 2: ATTACK-PATH CHAINING & LATERAL MOVEMENT MODELS
# ============================================================================

AttackStage = Literal[
    "INITIAL_ACCESS",
    "EXECUTION",
    "PERSISTENCE",
    "PRIVILEGE_ESCALATION",
    "CREDENTIAL_ACCESS",
    "DISCOVERY",
    "LATERAL_MOVEMENT",
    "COLLECTION",
    "EXFILTRATION",
    "IMPACT"
]


class AttackHop(BaseModel):
    """A single deterministic stage/node in a chained attack path."""
    step_number: int = Field(..., description="1-based chronological hop index in the attack path")
    finding_id: str = Field(..., description="Finding identifier anchor (e.g. SEC-001)")
    asset: str = Field(..., description="Target asset or service at this step")
    title: str = Field(..., description="Title of the finding exploited at this step")
    stage: AttackStage = Field(..., description="Cyber Kill Chain stage")
    mitre_technique_id: str = Field(..., description="MITRE ATT&CK technique identifier (e.g. T1190)")
    mitre_technique_name: str = Field(..., description="MITRE ATT&CK technique title (e.g. Exploit Public-Facing Application)")
    prerequisites: str = Field(..., description="Prerequisite access or conditions required by the attacker")
    attacker_gain: str = Field(..., description="Capabilities, tokens, or network foothold achieved after exploitation")


class AttackPathNarrative(BaseModel):
    """Schema-constrained AI narrative synthesizing the end-to-end breach scenario."""
    executive_scenario: str = Field(..., description="1-2 sentence high-level breach narrative for leadership")
    step_by_step_walkthrough: List[str] = Field(..., description="Sequential walkthrough of how the attacker pivots across nodes")
    choke_point_justification: str = Field(..., description="Detailed explanation of why remediating the choke point severs the chain")
    detection_guidance: str = Field(..., description="Actionable SIEM / EDR detection queries or log hunting rules")


class AttackPath(BaseModel):
    """Deterministic multi-hop attack path linking vulnerabilities into an adversary kill chain."""
    path_id: str = Field(..., description="Unique path identifier (e.g. PATH-001)")
    title: str = Field(..., description="Descriptive scenario title (e.g. Internet-to-Core Database Breach)")
    target_crown_jewel: str = Field(..., description="Ultimate high-value target asset or data store (e.g. prod-db, corp-s3)")
    initial_access_finding_id: str = Field(..., description="Entry point finding ID")
    choke_point_finding_id: str = Field(..., description="The single highest-leverage finding to fix to break the entire path")
    choke_point_asset: str = Field(..., description="Asset where the choke point finding resides")
    choke_point_rationale: str = Field(..., description="Deterministic justification for why this node is the critical choke point")
    composite_path_score: float = Field(..., ge=0.0, le=100.0, description="Aggregate exploitability risk score of the attack path")
    hops: List[AttackHop] = Field(default_factory=list, description="Ordered sequence of attack hops")
    narrative: Optional[AttackPathNarrative] = Field(None, description="Grounded AI breach narrative")


class AttackPathReport(BaseModel):
    """Complete attack-path chaining and lateral movement analysis report."""
    report_title: str = "Attack-Path Chaining & Lateral Movement Analysis Report"
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    total_findings_evaluated: int = Field(..., description="Number of findings evaluated for chaining")
    total_paths_identified: int = Field(..., description="Number of viable multi-hop attack paths discovered")
    critical_paths_count: int = Field(..., description="Number of paths terminating in crown-jewel compromise")
    key_choke_points: List[str] = Field(default_factory=list, description="Unique finding IDs that act as critical choke points")
    paths: List[AttackPath] = Field(default_factory=list, description="Discovered attack paths sorted by composite risk")


# ============================================================================
# MILESTONE 3: NATURAL LANGUAGE QUERY ENGINE (NL-TO-FILTER) MODELS
# ============================================================================

FilterOperator = Literal[
    "EQ",
    "NEQ",
    "GT",
    "GTE",
    "LT",
    "LTE",
    "CONTAINS",
    "IN",
    "NOT_IN",
    "BETWEEN"
]

FilterField = Literal[
    "severity",
    "cvss_score",
    "epss_score",
    "epss_percentile",
    "cisa_kev_listed",
    "asset",
    "environment",
    "category",
    "status",
    "priority_tier",
    "ssvc_decision",
    "composite_risk_score",
    "component",
    "title",
    "finding_id",
    "cve_id"
]


class FilterClause(BaseModel):
    """A single deterministic filter condition."""
    field: FilterField = Field(..., description="Target property on the finding record")
    operator: FilterOperator = Field(..., description="Comparison or inclusion operator")
    value: Any = Field(..., description="Operand value (number, string, boolean, or list)")


class StructuredFilterQuery(BaseModel):
    """Schema-constrained Filter Abstract Syntax Tree (AST) compiled from natural language."""
    raw_query: str = Field(..., description="Original plain English user query")
    logical_operator: Literal["AND", "OR"] = Field("AND", description="Combination logic across clauses")
    clauses: List[FilterClause] = Field(default_factory=list, description="List of filter clauses")
    explanation: str = Field(..., description="Plain English description of the compiled query filter")
    sort_by: Optional[str] = Field(None, description="Optional field to sort results by (e.g. composite_risk_score, cvss_score)")
    sort_order: Literal["ASC", "DESC"] = Field("DESC", description="Sort direction")
    limit: Optional[int] = Field(None, description="Maximum number of records to return")


class NLQueryResult(BaseModel):
    """Execution result of a natural language query against the finding inventory."""
    query: str = Field(..., description="Original natural language query")
    compiled_filter: StructuredFilterQuery = Field(..., description="Compiled structured filter AST")
    interpretation: str = Field(..., description="Human-readable explanation of query logic applied")
    total_matched: int = Field(..., description="Total number of findings matching the filter")
    matched_finding_ids: List[str] = Field(default_factory=list, description="IDs of matching findings")
    matched_findings: List[Dict[str, Any]] = Field(default_factory=list, description="Serialized matching finding records")
    execution_time_ms: float = Field(0.0, description="Query execution latency in milliseconds")


# ==============================================================================
# Milestone 4: Next-Check Advisory Scanner Suggester Models
# ==============================================================================
from ai_advisory.next_check.models import (
    NextCheckType,
    SafetyRating,
    NextCheckSuggestion,
    FindingNextCheckPlan,
    BatchNextCheckReport
)

# ==============================================================================
# Milestone 5: Human-in-the-Loop Sign-off & Enterprise Dispatch Models
# ==============================================================================
from ai_advisory.dispatch.models import (
    ReviewState,
    DispatchTarget,
    RejectionReason,
    ItemType,
    SignoffRecord,
    DispatchReceipt,
    AuditEvent,
    TransitionRequest,
    DispatchRequest,
)
