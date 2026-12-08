"""
Unified Dispatch and Sign-off Service.
Orchestrates human review lifecycles, analyst edit tracking, enterprise connectors,
and cryptographic audit logging.
"""

from __future__ import annotations
import os
import json
import logging
import tempfile
import threading
from typing import Dict, List, Optional, Set, Tuple, Any
from datetime import datetime, timezone

from .models import (
    ReviewState,
    DispatchTarget,
    RejectionReason,
    ItemType,
    SignoffRecord,
    DispatchReceipt,
    AuditEvent,
    TransitionRequest,
    DispatchRequest
)
from .state_machine import ReviewStateMachine, StateTransitionError
from .audit_logger import AuditLogger
from .edit_distance import analyze_remediation_edits
from .connectors import (
    BaseDispatchConnector,
    MockDispatchConnector,
    JiraDispatchConnector,
    GitHubDispatchConnector,
    ServiceNowDispatchConnector
)

logger = logging.getLogger("ai_advisory.dispatch.service")


class DispatchService:
    """
    Core orchestrator managing advisory sign-off records and enterprise dispatches.
    """

    def __init__(
        self,
        storage_path: Optional[str] = None,
        audit_log_path: Optional[str] = None
    ):
        if storage_path:
            self.storage_path = storage_path
        else:
            root_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
            self.storage_path = os.path.join(root_dir, "logs", "signoff_records.json")

        self.audit_logger = AuditLogger(log_path=audit_log_path)
        self._lock = threading.RLock()
        self._records: Dict[str, SignoffRecord] = {}
        self._in_flight_dispatches: Set[str] = set()
        self._load_records()

    def _commit_with_audit(
        self,
        item_id: str,
        prior_snapshot: Optional[SignoffRecord],
        updated_record: SignoffRecord,
        event_type: str,
        to_state: ReviewState,
        from_state: Optional[ReviewState],
        analyst_id: Optional[str],
        details: Dict[str, Any],
    ) -> None:
        """Persist state mutation and audit event together, rolling back state if audit append fails."""
        self._records[item_id] = updated_record
        self._save_records()
        try:
            self.audit_logger.record_event(
                item_id=item_id,
                event_type=event_type,
                to_state=to_state,
                from_state=from_state,
                analyst_id=analyst_id,
                details=details,
            )
        except Exception:
            if prior_snapshot is None:
                self._records.pop(item_id, None)
            else:
                self._records[item_id] = prior_snapshot
            try:
                self._save_records()
            except Exception as rollback_err:  # pragma: no cover - double-fault safeguard
                logger.error(f"Rollback save failed for '{item_id}': {rollback_err}")
            raise

    def _load_records(self) -> None:
        """Load persistent records from disk."""
        with self._lock:
            if not os.path.exists(self.storage_path):
                return
            try:
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item_dict in data:
                        rec = SignoffRecord.model_validate(item_dict)
                        self._records[rec.item_id] = rec
            except Exception as e:
                logger.warning(f"Could not load signoff records from {self.storage_path}: {e}")

    def _save_records(self) -> None:
        """Persist records atomically to disk using temporary file swap."""
        abs_path = os.path.abspath(self.storage_path)
        parent_dir = os.path.dirname(abs_path)
        os.makedirs(parent_dir, exist_ok=True)
        with self._lock:
            tmp_path: Optional[str] = None
            try:
                serialized = [rec.model_dump() for rec in self._records.values()]
                fd, tmp_path = tempfile.mkstemp(prefix=".signoff_", suffix=".tmp", dir=parent_dir)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(serialized, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, abs_path)
                tmp_path = None
            except Exception as e:
                logger.error(f"Failed to persist signoff records: {e}")
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

    def register_item(
        self,
        item_id: str,
        item_type: ItemType,
        title: str,
        severity: str,
        ai_original_remediation: str,
        context_metadata: Optional[Dict[str, Any]] = None,
        auto_submit_for_review: bool = True
    ) -> SignoffRecord:
        """
        Register a new advisory proposal as DRAFT (or move directly to PENDING_REVIEW).
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        initial_state = ReviewState.PENDING_REVIEW if auto_submit_for_review else ReviewState.DRAFT

        record = SignoffRecord(
            item_id=item_id,
            item_type=item_type,
            title=title,
            severity=severity,
            current_state=initial_state,
            ai_original_remediation=ai_original_remediation,
            created_at=now_iso,
            updated_at=now_iso,
            context_metadata=context_metadata or {}
        )

        with self._lock:
            self._records[item_id] = record
            self._save_records()

        # Audit event
        self.audit_logger.record_event(
            item_id=item_id,
            event_type="CREATED",
            to_state=initial_state,
            from_state=None,
            analyst_id="system",
            details={
                "title": title,
                "severity": severity,
                "item_type": item_type.value,
                "auto_submitted": auto_submit_for_review
            }
        )

        return record

    def upsert_pending_proposal(
        self,
        item_id: str,
        item_type: ItemType,
        title: str,
        severity: str,
        ai_original_remediation: str,
        context_metadata: Optional[Dict[str, Any]] = None,
        auto_submit_for_review: bool = True
    ) -> SignoffRecord:
        """
        Register an item if absent, or refresh its AI proposal metadata when it is still
        awaiting human review without analyst edits.
        """
        with self._lock:
            existing = self._records.get(item_id)
            if existing is None:
                return self.register_item(
                    item_id=item_id,
                    item_type=item_type,
                    title=title,
                    severity=severity,
                    ai_original_remediation=ai_original_remediation,
                    context_metadata=context_metadata,
                    auto_submit_for_review=auto_submit_for_review
                )

            if (
                existing.current_state in (ReviewState.DRAFT, ReviewState.PENDING_REVIEW)
                and not existing.human_edited_remediation
            ):
                changed = False
                if ai_original_remediation and existing.ai_original_remediation != ai_original_remediation:
                    existing.ai_original_remediation = ai_original_remediation
                    changed = True
                if context_metadata:
                    merged_meta = {**existing.context_metadata, **context_metadata}
                    if merged_meta != existing.context_metadata:
                        existing.context_metadata = merged_meta
                        changed = True
                if existing.title != title or existing.severity != severity:
                    existing.title = title
                    existing.severity = severity
                    changed = True
                if changed:
                    existing.updated_at = datetime.now(timezone.utc).isoformat()
                    self._save_records()
            return existing

    def get_record(self, item_id: str) -> Optional[SignoffRecord]:
        """Fetch signoff record by ID."""
        with self._lock:
            return self._records.get(item_id)

    def list_records(
        self,
        state: Optional[ReviewState] = None,
        item_type: Optional[ItemType] = None
    ) -> List[SignoffRecord]:
        """List records with optional state and type filtering."""
        with self._lock:
            results = list(self._records.values())
        if state is not None:
            results = [r for r in results if r.current_state == state]
        if item_type is not None:
            results = [r for r in results if r.item_type == item_type]
        # Sort by updated_at descending
        results.sort(key=lambda r: r.updated_at, reverse=True)
        return results

    def transition_record(
        self,
        item_id: str,
        request: TransitionRequest
    ) -> SignoffRecord:
        """
        Execute a validated state transition on an advisory proposal.
        Computes edit distance metrics and writes to the cryptographic audit ledger.
        """
        with self._lock:
            record = self.get_record(item_id)
            if not record:
                raise KeyError(f"Signoff record for '{item_id}' not found.")

            # 1. Validate transition
            ReviewStateMachine.validate_transition(
                current_state=record.current_state,
                target_state=request.target_state,
                analyst_id=request.analyst_id,
                rejection_reason=request.rejection_reason
            )

            prior_snapshot = record.model_copy(deep=True)
            prior_state = record.current_state
            now_iso = datetime.now(timezone.utc).isoformat()
            event_details: Dict[str, Any] = {"notes": request.notes}

            # 2. Handle Approval Logic (compute edit distance & tokens)
            if request.target_state == ReviewState.APPROVED:
                record.analyst_id = request.analyst_id
                record.analyst_notes = request.notes
                if request.edited_remediation:
                    record.human_edited_remediation = request.edited_remediation
                    lev_ratio, token_ratio = analyze_remediation_edits(
                        record.ai_original_remediation,
                        request.edited_remediation
                    )
                    record.edit_distance_ratio = lev_ratio
                    record.token_overlap_ratio = token_ratio
                    event_details["edit_distance_ratio"] = lev_ratio
                    event_details["token_overlap_ratio"] = token_ratio
                else:
                    record.edit_distance_ratio = 1.0
                    record.token_overlap_ratio = 1.0

                record.current_state = ReviewState.APPROVED
                event_type = "APPROVED"

            # 3. Handle Rejection Logic
            elif request.target_state == ReviewState.REJECTED:
                record.analyst_id = request.analyst_id
                record.analyst_notes = request.notes
                record.rejection_reason = request.rejection_reason
                record.current_state = ReviewState.REJECTED
                event_details["rejection_reason"] = request.rejection_reason.value if request.rejection_reason else None
                event_type = "REJECTED"

            # 4. Handle Reopen or Submit
            elif request.target_state == ReviewState.PENDING_REVIEW:
                record.analyst_id = request.analyst_id
                record.analyst_notes = request.notes
                record.current_state = ReviewState.PENDING_REVIEW
                event_type = "REOPENED" if prior_state == ReviewState.REJECTED else "SUBMITTED_FOR_REVIEW"

            else:
                record.current_state = request.target_state
                event_type = "STATE_TRANSITION"

            record.updated_at = now_iso
            self._commit_with_audit(
                item_id=item_id,
                prior_snapshot=prior_snapshot,
                updated_record=record,
                event_type=event_type,
                to_state=record.current_state,
                from_state=prior_state,
                analyst_id=request.analyst_id,
                details=event_details,
            )

            return record

    def dispatch_record(
        self,
        request: DispatchRequest
    ) -> DispatchReceipt:
        """
        Dispatch an approved sign-off record to an external enterprise integration.
        Enforces the mandatory prerequisite that the item must be APPROVED without holding
        the service lock across outbound HTTP calls.
        """
        with self._lock:
            record = self.get_record(request.item_id)
            if not record:
                raise KeyError(f"Signoff record for '{request.item_id}' not found.")

            ReviewStateMachine.validate_transition(
                current_state=record.current_state,
                target_state=ReviewState.DISPATCHED,
                analyst_id=request.analyst_id
            )

            if not request.dry_run:
                if request.item_id in self._in_flight_dispatches:
                    raise RuntimeError(f"Live dispatch already in progress for '{request.item_id}'.")
                self._in_flight_dispatches.add(request.item_id)

            record_snapshot = record.model_copy(deep=True)

            connector: BaseDispatchConnector
            if request.target == DispatchTarget.JIRA:
                connector = JiraDispatchConnector()
            elif request.target in (DispatchTarget.GITHUB_ISSUE, DispatchTarget.GITHUB_PR):
                connector = GitHubDispatchConnector(target=request.target)
            elif request.target == DispatchTarget.SERVICENOW:
                connector = ServiceNowDispatchConnector()
            else:
                connector = MockDispatchConnector()

        try:
            receipt = connector.dispatch(
                record=record_snapshot,
                dry_run=request.dry_run,
                project_key=request.project_key,
                repo=request.repo,
                base_branch=request.base_branch,
                branch_name=request.branch_name,
                file_path=request.file_path,
                draft_pr=request.draft_pr,
            )

            with self._lock:
                latest_record = self.get_record(request.item_id)
                if not latest_record:
                    raise KeyError(f"Signoff record for '{request.item_id}' not found after dispatch.")

                ReviewStateMachine.validate_transition(
                    current_state=latest_record.current_state,
                    target_state=ReviewState.DISPATCHED,
                    analyst_id=request.analyst_id
                )

                prior_snapshot = latest_record.model_copy(deep=True)
                now_iso = datetime.now(timezone.utc).isoformat()
                latest_record.dispatch_receipts.append(receipt)
                if not request.dry_run:
                    latest_record.current_state = ReviewState.DISPATCHED
                latest_record.updated_at = now_iso

                self._commit_with_audit(
                    item_id=request.item_id,
                    prior_snapshot=prior_snapshot,
                    updated_record=latest_record,
                    event_type="DISPATCHED",
                    to_state=latest_record.current_state,
                    from_state=ReviewState.APPROVED,
                    analyst_id=request.analyst_id,
                    details={
                        "target": request.target.value,
                        "external_id": receipt.external_id,
                        "dry_run": request.dry_run,
                        "status": receipt.status,
                        "receipt_url": receipt.url,
                    },
                )
                return receipt
        finally:
            if not request.dry_run:
                with self._lock:
                    self._in_flight_dispatches.discard(request.item_id)

    def get_audit_trail(
        self,
        item_id: Optional[str] = None,
        limit: int = 100
    ) -> List[AuditEvent]:
        """Query cryptographic audit ledger."""
        return self.audit_logger.get_events(item_id=item_id, limit=limit)

    def verify_audit_log(self) -> Tuple[bool, Optional[str]]:
        """Verify SHA-256 chain integrity of the audit log."""
        return self.audit_logger.verify_integrity()
