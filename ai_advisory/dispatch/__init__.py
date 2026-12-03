"""
Milestone 5: Human-in-the-Loop Sign-off & Enterprise Dispatch Package.
"""

from .models import (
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
from .state_machine import ReviewStateMachine, StateTransitionError
from .audit_logger import AuditLogger
from .edit_distance import (
    compute_levenshtein_distance,
    compute_normalized_levenshtein_ratio,
    compute_token_jaccard_similarity,
    analyze_remediation_edits,
)
from .service import DispatchService
from .connectors import (
    BaseDispatchConnector,
    MockDispatchConnector,
    JiraDispatchConnector,
    GitHubDispatchConnector,
    ServiceNowDispatchConnector,
)

__all__ = [
    "ReviewState",
    "DispatchTarget",
    "RejectionReason",
    "ItemType",
    "SignoffRecord",
    "DispatchReceipt",
    "AuditEvent",
    "TransitionRequest",
    "DispatchRequest",
    "ReviewStateMachine",
    "StateTransitionError",
    "AuditLogger",
    "compute_levenshtein_distance",
    "compute_normalized_levenshtein_ratio",
    "compute_token_jaccard_similarity",
    "analyze_remediation_edits",
    "DispatchService",
    "BaseDispatchConnector",
    "MockDispatchConnector",
    "JiraDispatchConnector",
    "GitHubDispatchConnector",
    "ServiceNowDispatchConnector",
]
