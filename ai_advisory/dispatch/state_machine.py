"""
State machine governing Human-in-the-Loop review transitions.
Enforces the mandatory approval gate prior to enterprise ticket dispatch.
"""

from __future__ import annotations
from typing import Set, Tuple, Optional, Dict
from .models import ReviewState, RejectionReason


class StateTransitionError(ValueError):
    """Raised when an invalid or unauthorized state transition is requested."""
    pass


# Deterministic State Transition Matrix
# key: (current_state, target_state) -> description
ALLOWED_TRANSITIONS: Dict[Tuple[ReviewState, ReviewState], str] = {
    (ReviewState.DRAFT, ReviewState.PENDING_REVIEW): "Submit AI advisory draft to human analyst queue",
    (ReviewState.DRAFT, ReviewState.REJECTED): "Direct initial rejection of invalid or out-of-scope proposal",
    (ReviewState.PENDING_REVIEW, ReviewState.APPROVED): "Human analyst signs off on advisory & remediation",
    (ReviewState.PENDING_REVIEW, ReviewState.REJECTED): "Human analyst rejects advisory with structured reason",
    (ReviewState.REJECTED, ReviewState.PENDING_REVIEW): "Re-evaluating rejected item due to updated telemetry",
    (ReviewState.APPROVED, ReviewState.PENDING_REVIEW): "Revoking approval back to review for further edits",
    (ReviewState.APPROVED, ReviewState.DISPATCHED): "Publishing approved item to enterprise ticketing/PR system",
}


class ReviewStateMachine:
    """
    Validates and enforces transitions in the human review lifecycle.
    """

    @classmethod
    def validate_transition(
        cls,
        current_state: ReviewState,
        target_state: ReviewState,
        analyst_id: Optional[str] = None,
        rejection_reason: Optional[RejectionReason] = None
    ) -> None:
        """
        Validate whether a requested transition is legally allowed.
        Raises StateTransitionError if invalid or missing required metadata.
        """
        # 1. No-op transitions
        if current_state == target_state:
            return

        # 2. Check transition graph
        key = (current_state, target_state)
        if key not in ALLOWED_TRANSITIONS:
            # Special explanation for attempted unapproved dispatch
            if target_state == ReviewState.DISPATCHED and current_state != ReviewState.APPROVED:
                raise StateTransitionError(
                    f"Illegal dispatch: item is in state '{current_state.value}'. "
                    f"Items must be explicitly '{ReviewState.APPROVED.value}' by a human analyst before dispatch."
                )
            if current_state == ReviewState.DISPATCHED:
                raise StateTransitionError(
                    f"Terminal state: item is already '{ReviewState.DISPATCHED.value}' and cannot be transitioned."
                )
            raise StateTransitionError(
                f"Invalid state transition from '{current_state.value}' to '{target_state.value}'."
            )

        # 3. Validation requirements for specific target states
        if target_state == ReviewState.APPROVED:
            if not analyst_id or not analyst_id.strip():
                raise StateTransitionError("Approval requires a valid analyst identity (analyst_id).")

        if target_state == ReviewState.REJECTED:
            if not rejection_reason:
                raise StateTransitionError(
                    "Rejection requires an explicit RejectionReason (e.g. FALSE_POSITIVE, DUPLICATE_REPORT)."
                )

        if target_state == ReviewState.DISPATCHED:
            if not analyst_id or not analyst_id.strip():
                raise StateTransitionError("Dispatch requires an authorizing analyst identity (analyst_id).")
