"""Domain data models for Milestone 6: Supervised False-Positive Classifier & Posture Drift Analytics."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class FeatureContribution(BaseModel):
    """Single feature contribution toward the false-positive prediction."""

    feature_name: str = Field(..., description="Human-readable feature identifier")
    feature_value: float = Field(..., description="Normalized numeric value of the feature")
    weight: float = Field(..., description="Learned or prior logistic weight")
    contribution: float = Field(..., description="Signed log-odds contribution (weight * value)")


class FalsePositivePrediction(BaseModel):
    """Calibrated false-positive advisory prediction for a security finding."""

    finding_id: str = Field(..., description="Target finding identifier")
    false_positive_probability: float = Field(
        ..., ge=0.0, le=1.0, description="Predicted probability that finding is a false positive / suppressible"
    )
    predicted_label: Literal[
        "LIKELY_FALSE_POSITIVE", "UNCERTAIN", "LIKELY_TRUE_POSITIVE"
    ] = Field(..., description="Categorical classification band")
    confidence: float = Field(
        ..., ge=0.0, le=1.0, description="Model certainty computed as 2 * |p - 0.5|"
    )
    model_version: str = Field(..., description="Identifier of the classifier state used")
    training_samples_count: int = Field(0, ge=0, description="Number of labeled samples used to fit weights")
    used_cold_start_prior: bool = Field(
        True, description="True when domain priors were used because insufficient labeled feedback exists"
    )
    top_reasons: List[FeatureContribution] = Field(
        default_factory=list, description="Top feature drivers influencing the score"
    )
    recommendation: Literal[
        "SUGGEST_SUPPRESSION_REVIEW", "STANDARD_TRIAGE", "PRIORITY_ESCALATION"
    ] = Field(..., description="Advisory triage recommendation")


class ClassifierMetrics(BaseModel):
    """Empirical evaluation metrics computed over labeled training samples."""

    samples_total: int = Field(0, ge=0, description="Total labeled records evaluated")
    positive_fp_count: int = Field(0, ge=0, description="Samples labeled false positive / suppressible (y=1)")
    negative_tp_count: int = Field(0, ge=0, description="Samples labeled true positive / approved (y=0)")
    accuracy: float = Field(0.0, ge=0.0, le=1.0)
    precision: float = Field(0.0, ge=0.0, le=1.0)
    recall: float = Field(0.0, ge=0.0, le=1.0)
    f1_score: float = Field(0.0, ge=0.0, le=1.0)
    brier_score: float = Field(0.0, ge=0.0, le=1.0, description="Mean squared probability calibration error")
    roc_auc: Optional[float] = Field(None, ge=0.0, le=1.0, description="Cross-validated ROC-AUC score")
    backend: str = Field("pure_python_logreg", description="Active classifier training backend")
    trained_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 timestamp of last model training",
    )


class ClassifierStatus(BaseModel):
    """Public status snapshot of the Supervised False-Positive Classifier."""

    model_version: str
    used_cold_start_prior: bool
    metrics: ClassifierMetrics
    feature_weights: Dict[str, float] = Field(default_factory=dict)


class DriftSnapshot(BaseModel):
    """Immutable timestamped posture snapshot across a scan cycle or release."""

    snapshot_id: str = Field(..., description="Unique snapshot identifier")
    label: Optional[str] = Field(None, description="Optional release or scan cycle label")
    captured_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 snapshot timestamp",
    )
    total_findings: int = Field(0, ge=0)
    severity_counts: Dict[str, int] = Field(default_factory=dict)
    priority_counts: Dict[str, int] = Field(default_factory=dict)
    mean_composite_risk: float = Field(0.0, ge=0.0, le=100.0)
    max_composite_risk: float = Field(0.0, ge=0.0, le=100.0)
    kev_count: int = Field(0, ge=0)
    cluster_count: int = Field(0, ge=0)
    finding_ids: List[str] = Field(default_factory=list)


class MTTRBreakdown(BaseModel):
    """Mean-Time-to-Remediate (MTTR) statistics computed from sign-off & dispatch lifecycles."""

    overall_mttr_hours: Optional[float] = Field(
        None, ge=0.0, description="Mean hours to approval/dispatch across resolved sign-off records"
    )
    by_priority: Dict[str, Optional[float]] = Field(
        default_factory=dict, description="Mean remediation hours grouped by Priority enum value"
    )
    resolved_or_dispatched_count: int = Field(0, ge=0)
    open_aging_hours_avg: Optional[float] = Field(
        None, ge=0.0, description="Average age in hours of pending/draft findings"
    )


class PostureDriftReport(BaseModel):
    """Comprehensive release-over-release posture drift and ROI telemetry."""

    baseline_snapshot_id: str
    current_snapshot_id: str
    baseline_captured_at: str
    current_captured_at: str
    total_baseline: int = Field(0, ge=0)
    total_current: int = Field(0, ge=0)
    newly_introduced_ids: List[str] = Field(default_factory=list)
    resolved_ids: List[str] = Field(default_factory=list)
    recurring_ids: List[str] = Field(default_factory=list)
    net_finding_delta: int = 0
    mean_risk_delta: float = 0.0
    severity_deltas: Dict[str, int] = Field(default_factory=dict)
    mttr: MTTRBreakdown = Field(default_factory=MTTRBreakdown)
    noise_suppression_rate: float = Field(
        0.0, ge=0.0, le=100.0, description="Percentage of findings suppressed by clustering or high-confidence FP flagging"
    )
    estimated_analyst_hours_saved: float = Field(
        0.0, ge=0.0, description="Estimated triage hours saved via deduplication and FP filtering"
    )
    drift_direction: Literal["IMPROVING", "DEGRADING", "STABLE"] = "STABLE"
    executive_summary: str = ""
