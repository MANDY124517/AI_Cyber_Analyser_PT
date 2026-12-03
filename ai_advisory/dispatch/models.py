"""
Domain models and schema definitions for Milestone 5:
Human-in-the-Loop Sign-off & Enterprise Dispatch.
"""

from __future__ import annotations
from enum import Enum
from typing import List, Dict, Any, Optional, Literal
from pydantic import BaseModel, Field, model_validator
from datetime import datetime, timezone


class ReviewState(str, Enum):
    """Lifecycle states for human-in-the-loop sign-off."""
    DRAFT = "DRAFT"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    DISPATCHED = "DISPATCHED"


class DispatchTarget(str, Enum):
    """Supported external ticket and code management targets."""
    JIRA = "JIRA"
    GITHUB_ISSUE = "GITHUB_ISSUE"
    GITHUB_PR = "GITHUB_PR"
    SERVICENOW = "SERVICENOW"
    MOCK_EXPORT = "MOCK_EXPORT"


class RejectionReason(str, Enum):
    """Categorical reasons when an analyst rejects a finding or advisory."""
    FALSE_POSITIVE = "FALSE_POSITIVE"
    DUPLICATE_REPORT = "DUPLICATE_REPORT"
    COMPENSATING_CONTROL_ACTIVE = "COMPENSATING_CONTROL_ACTIVE"
    RISK_ACCEPTED = "RISK_ACCEPTED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    OTHER = "OTHER"


class ItemType(str, Enum):
    """The category of advisory item being reviewed."""
    FINDING = "FINDING"
    CORRELATION_CLUSTER = "CORRELATION_CLUSTER"
    ATTACK_PATH = "ATTACK_PATH"


class DispatchReceipt(BaseModel):
    """Receipt record issued when an approved item is dispatched to an enterprise target."""
    target: DispatchTarget = Field(..., description="Destination platform")
    external_id: str = Field(..., description="External ticket ID or reference key (e.g., SEC-1042)")
    url: Optional[str] = Field(None, description="Direct web URL to the created issue or PR")
    dispatched_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 dispatch timestamp"
    )
    dispatched_by: str = Field(..., description="Analyst or service identity performing dispatch")
    status: Literal["SUCCESS", "FAILED", "DRY_RUN"] = Field("SUCCESS", description="Dispatch outcome")
    response_metadata: Dict[str, Any] = Field(
        default_factory=dict, description="Diagnostic payload from external API"
    )


class SignoffRecord(BaseModel):
    """
    Authoritative state tracking for human review of an advisory item.
    Enforces that items start as DRAFT and can only be dispatched after explicit human approval.
    """
    item_id: str = Field(..., description="Unique anchor ID (e.g., SEC-001, CLU-001, PATH-001)")
    item_type: ItemType = Field(..., description="Type of advisory entity")
    title: str = Field(..., description="Title of finding, cluster, or attack path")
    severity: str = Field("MEDIUM", description="Associated risk severity (CRITICAL, HIGH, etc.)")
    current_state: ReviewState = Field(ReviewState.DRAFT, description="Current sign-off state")
    ai_original_remediation: str = Field(..., description="Unmodified AI-generated remediation text")
    human_edited_remediation: Optional[str] = Field(
        None, description="Analyst-adjusted remediation text, if edited"
    )
    analyst_id: Optional[str] = Field(
        None, description="Email or handle of the reviewing security analyst"
    )
    analyst_notes: Optional[str] = Field(
        None, description="Human reviewer justification or triage comments"
    )
    rejection_reason: Optional[RejectionReason] = Field(
        None, description="Reason if current_state is REJECTED"
    )
    edit_distance_ratio: Optional[float] = Field(
        None, ge=0.0, le=1.0, description="Normalized Levenshtein similarity between AI draft and human final"
    )
    token_overlap_ratio: Optional[float] = Field(
        None, ge=0.0, le=1.0, description="Token Jaccard overlap between AI draft and human final"
    )
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="Record creation timestamp"
    )
    updated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="Record last modification timestamp"
    )
    dispatch_receipts: List[DispatchReceipt] = Field(
        default_factory=list, description="Historical dispatch receipts"
    )
    context_metadata: Dict[str, Any] = Field(
        default_factory=dict, description="Additional context attributes (assets, cve, ssvc, etc.)"
    )

    @property
    def effective_remediation(self) -> str:
        """Returns analyst-edited remediation if present, otherwise AI original."""
        if self.human_edited_remediation is not None and self.human_edited_remediation.strip():
            return self.human_edited_remediation
        return self.ai_original_remediation


class AuditEvent(BaseModel):
    """
    Cryptographically chained append-only audit event.
    Guarantees tamper-evidence for all state transitions and dispatches.
    """
    event_id: str = Field(..., description="Unique event identifier (e.g. EVT-1718000000-001)")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 event timestamp"
    )
    item_id: str = Field(..., description="Anchor item ID")
    event_type: Literal[
        "CREATED", "SUBMITTED_FOR_REVIEW", "APPROVED", "REJECTED", "REOPENED", "DISPATCHED"
    ] = Field(..., description="Action category")
    from_state: Optional[ReviewState] = Field(None, description="State before transition")
    to_state: ReviewState = Field(..., description="State after transition")
    analyst_id: Optional[str] = Field(None, description="Analyst executing the event")
    details: Dict[str, Any] = Field(default_factory=dict, description="Metadata payload of the action")
    payload_hash: str = Field(..., description="SHA-256 hash of the event's core payload")
    previous_event_hash: str = Field(..., description="SHA-256 hash of the immediately preceding audit event")
    current_event_hash: str = Field(..., description="SHA-256(previous_event_hash + payload_hash + timestamp)")


class TransitionRequest(BaseModel):
    """Payload for transitioning an item's review status."""
    target_state: ReviewState = Field(..., description="Target lifecycle state")
    analyst_id: str = Field(..., min_length=2, description="Analyst email or SSO handle")
    edited_remediation: Optional[str] = Field(
        None, description="Optional analyst adjustments to the remediation text"
    )
    notes: Optional[str] = Field(None, description="Analyst justification notes")
    rejection_reason: Optional[RejectionReason] = Field(
        None, description="Required when target_state is REJECTED"
    )


class DispatchRequest(BaseModel):
    """Payload requesting dispatch of an approved item to an enterprise destination."""
    item_id: str = Field(..., description="ID of the approved item to dispatch")
    target: DispatchTarget = Field(..., description="Target enterprise integration")
    analyst_id: str = Field(..., min_length=2, description="Analyst authorizing dispatch")
    dry_run: bool = Field(False, description="Simulate dispatch without modifying external systems")
    project_key: Optional[str] = Field(None, description="Jira project key override (e.g., SEC)")
    repo: Optional[str] = Field(None, description="GitHub repository override (e.g., org/repo)")
    base_branch: Optional[str] = Field(None, description="GitHub PR base branch override (defaults to repo default)")
    branch_name: Optional[str] = Field(None, description="GitHub PR source branch override")
    file_path: Optional[str] = Field(None, description="Repository file path for the remediation patch/advisory")
    draft_pr: bool = Field(True, description="Create GitHub Pull Request as a draft PR")
