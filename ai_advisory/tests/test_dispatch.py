"""
Unit & Integration Test Suite for Milestone 5:
Human-in-the-Loop Sign-off & Enterprise Dispatch.
Tests review state machine, edit-distance metrics, SHA-256 hash chain audit logging,
enterprise connectors, and FastAPI REST endpoints.
"""

import os
import json
import tempfile
import unittest
import pytest
from fastapi.testclient import TestClient

from ai_advisory.dispatch.models import (
    ReviewState,
    DispatchTarget,
    RejectionReason,
    ItemType,
    SignoffRecord,
    DispatchReceipt,
    TransitionRequest,
    DispatchRequest
)
from ai_advisory.dispatch.state_machine import ReviewStateMachine, StateTransitionError
from ai_advisory.dispatch.edit_distance import (
    compute_levenshtein_distance,
    compute_normalized_levenshtein_ratio,
    compute_token_jaccard_similarity,
    analyze_remediation_edits
)
from ai_advisory.dispatch.audit_logger import AuditLogger, GENESIS_HASH
from ai_advisory.dispatch.service import DispatchService
from ai_advisory.dispatch.connectors import (
    MockDispatchConnector,
    JiraDispatchConnector,
    GitHubDispatchConnector,
    ServiceNowDispatchConnector
)
from api.auth import get_expected_api_token
from api.server import app


class TestDispatchStateMachine(unittest.TestCase):
    """Test lifecycle transitions and strict safety boundaries."""

    def test_valid_approval_flow(self):
        # DRAFT -> PENDING_REVIEW
        ReviewStateMachine.validate_transition(ReviewState.DRAFT, ReviewState.PENDING_REVIEW)
        # PENDING_REVIEW -> APPROVED (with analyst_id)
        ReviewStateMachine.validate_transition(
            ReviewState.PENDING_REVIEW, ReviewState.APPROVED, analyst_id="analyst@corp.com"
        )
        # APPROVED -> DISPATCHED (with analyst_id)
        ReviewStateMachine.validate_transition(
            ReviewState.APPROVED, ReviewState.DISPATCHED, analyst_id="analyst@corp.com"
        )

    def test_rejection_requires_reason(self):
        with self.assertRaises(StateTransitionError):
            ReviewStateMachine.validate_transition(
                ReviewState.PENDING_REVIEW, ReviewState.REJECTED, analyst_id="analyst@corp.com"
            )

        # Valid with rejection_reason
        ReviewStateMachine.validate_transition(
            ReviewState.PENDING_REVIEW,
            ReviewState.REJECTED,
            analyst_id="analyst@corp.com",
            rejection_reason=RejectionReason.FALSE_POSITIVE
        )

    def test_approval_requires_analyst_id(self):
        with self.assertRaises(StateTransitionError):
            ReviewStateMachine.validate_transition(
                ReviewState.PENDING_REVIEW, ReviewState.APPROVED, analyst_id=""
            )

    def test_illegal_unapproved_dispatch(self):
        # Cannot dispatch directly from DRAFT
        with self.assertRaises(StateTransitionError) as ctx:
            ReviewStateMachine.validate_transition(ReviewState.DRAFT, ReviewState.DISPATCHED, analyst_id="analyst@corp.com")
        self.assertIn("must be explicitly 'APPROVED'", str(ctx.exception))

        # Cannot dispatch from PENDING_REVIEW
        with self.assertRaises(StateTransitionError) as ctx:
            ReviewStateMachine.validate_transition(ReviewState.PENDING_REVIEW, ReviewState.DISPATCHED, analyst_id="analyst@corp.com")
        self.assertIn("must be explicitly 'APPROVED'", str(ctx.exception))

        # Cannot dispatch from REJECTED
        with self.assertRaises(StateTransitionError) as ctx:
            ReviewStateMachine.validate_transition(ReviewState.REJECTED, ReviewState.DISPATCHED, analyst_id="analyst@corp.com")
        self.assertIn("must be explicitly 'APPROVED'", str(ctx.exception))

    def test_dispatched_is_terminal(self):
        with self.assertRaises(StateTransitionError) as ctx:
            ReviewStateMachine.validate_transition(ReviewState.DISPATCHED, ReviewState.PENDING_REVIEW)
        self.assertIn("Terminal state", str(ctx.exception))


class TestEditDistanceMetrics(unittest.TestCase):
    """Test Levenshtein and token overlap calculations."""

    def test_identical_strings(self):
        s = "Upgrade log4j-core to 2.17.1 immediately."
        lev, tok = analyze_remediation_edits(s, s)
        self.assertEqual(lev, 1.0)
        self.assertEqual(tok, 1.0)

    def test_none_edited_text(self):
        s = "Apply nginx rate limiting configuration."
        lev, tok = analyze_remediation_edits(s, None)
        self.assertEqual(lev, 1.0)
        self.assertEqual(tok, 1.0)

    def test_minor_human_edits(self):
        orig = "Upgrade log4j-core to 2.16.0 in pom.xml."
        edited = "Upgrade log4j-core to 2.17.1 in pom.xml and rebuild image."
        lev, tok = analyze_remediation_edits(orig, edited)
        self.assertGreater(lev, 0.60)
        self.assertGreaterEqual(tok, 0.50)

    def test_heavy_human_rewrite(self):
        orig = "Run apt-get update && apt-get upgrade -y on all servers."
        edited = "Rotate IAM credentials AKIAIOSFODNN7EXAMPLE and revoke AWS STS token immediately."
        lev, tok = analyze_remediation_edits(orig, edited)
        self.assertLess(lev, 0.40)
        self.assertLess(tok, 0.20)


class TestCryptographicAuditLogger(unittest.TestCase):
    """Test SHA-256 hash chaining and tamper-evidence."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.audit_path = os.path.join(self.temp_dir.name, "audit.jsonl")
        self.logger = AuditLogger(log_path=self.audit_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_hash_chain_creation_and_integrity(self):
        # 1. Record series of events
        e1 = self.logger.record_event(
            item_id="SEC-001",
            event_type="CREATED",
            to_state=ReviewState.DRAFT,
            analyst_id="system"
        )
        self.assertEqual(e1.previous_event_hash, GENESIS_HASH)

        e2 = self.logger.record_event(
            item_id="SEC-001",
            event_type="SUBMITTED_FOR_REVIEW",
            to_state=ReviewState.PENDING_REVIEW,
            from_state=ReviewState.DRAFT,
            analyst_id="lead@corp.com"
        )
        self.assertEqual(e2.previous_event_hash, e1.current_event_hash)

        e3 = self.logger.record_event(
            item_id="SEC-001",
            event_type="APPROVED",
            to_state=ReviewState.APPROVED,
            from_state=ReviewState.PENDING_REVIEW,
            analyst_id="lead@corp.com"
        )
        self.assertEqual(e3.previous_event_hash, e2.current_event_hash)

        # 2. Verify integrity
        is_valid, err = self.logger.verify_integrity()
        self.assertTrue(is_valid)
        self.assertIsNone(err)

    def test_tamper_detection(self):
        # Record 2 events
        self.logger.record_event("SEC-001", "CREATED", ReviewState.DRAFT)
        self.logger.record_event("SEC-001", "APPROVED", ReviewState.APPROVED, from_state=ReviewState.DRAFT, analyst_id="analyst@corp.com")

        # Tamper with the first line in the log file
        with open(self.audit_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        tampered = json.loads(lines[0])
        tampered["analyst_id"] = "hacker@malicious.com"
        lines[0] = json.dumps(tampered) + "\n"

        with open(self.audit_path, "w", encoding="utf-8") as f:
            f.writelines(lines)

        # Verification must catch tampering
        is_valid, err = self.logger.verify_integrity()
        self.assertFalse(is_valid)
        self.assertIsNotNone(err)
        self.assertIn("Payload hash mismatch", err)


class TestDispatchServiceAndConnectors(unittest.TestCase):
    """Test full dispatch service flow across mock, Jira, GitHub, and ServiceNow."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.storage_path = os.path.join(self.temp_dir.name, "records.json")
        self.audit_path = os.path.join(self.temp_dir.name, "audit.jsonl")
        self.service = DispatchService(storage_path=self.storage_path, audit_log_path=self.audit_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_register_and_approve_with_edit(self):
        orig_rem = "Upgrade package to 1.0.0"
        rec = self.service.register_item(
            item_id="CLU-001",
            item_type=ItemType.CORRELATION_CLUSTER,
            title="Log4j RCE in Production",
            severity="CRITICAL",
            ai_original_remediation=orig_rem,
            auto_submit_for_review=True
        )
        self.assertEqual(rec.current_state, ReviewState.PENDING_REVIEW)
        self.assertEqual(rec.effective_remediation, orig_rem)

        # Approve with analyst edit
        edited = "Upgrade package to 2.17.1 and verify LDAP egress."
        req = TransitionRequest(
            target_state=ReviewState.APPROVED,
            analyst_id="lead@corp.com",
            edited_remediation=edited,
            notes="Upgraded target patch version"
        )
        approved_rec = self.service.transition_record("CLU-001", req)
        self.assertEqual(approved_rec.current_state, ReviewState.APPROVED)
        self.assertEqual(approved_rec.effective_remediation, edited)
        self.assertIsNotNone(approved_rec.edit_distance_ratio)
        self.assertLess(approved_rec.edit_distance_ratio, 1.0)

    def test_reject_flow(self):
        self.service.register_item(
            item_id="SEC-002",
            item_type=ItemType.FINDING,
            title="Possible SSRF",
            severity="MEDIUM",
            ai_original_remediation="Block 169.254.169.254",
            auto_submit_for_review=True
        )

        req = TransitionRequest(
            target_state=ReviewState.REJECTED,
            analyst_id="analyst@corp.com",
            rejection_reason=RejectionReason.COMPENSATING_CONTROL_ACTIVE,
            notes="IMDSv2 is strictly enforced on this host"
        )
        rej_rec = self.service.transition_record("SEC-002", req)
        self.assertEqual(rej_rec.current_state, ReviewState.REJECTED)
        self.assertEqual(rej_rec.rejection_reason, RejectionReason.COMPENSATING_CONTROL_ACTIVE)

        # Attempt to dispatch rejected item -> must fail
        disp_req = DispatchRequest(
            item_id="SEC-002",
            target=DispatchTarget.JIRA,
            analyst_id="analyst@corp.com"
        )
        with self.assertRaises(StateTransitionError):
            self.service.dispatch_record(disp_req)

    def test_dispatch_approved_item_to_mock_and_jira(self):
        self.service.register_item(
            item_id="PATH-001",
            item_type=ItemType.ATTACK_PATH,
            title="Internet to Database Kill Chain",
            severity="CRITICAL",
            ai_original_remediation="Sever gateway exposure",
            context_metadata={"choke_point_finding_id": "SEC-001", "choke_point_asset": "gw.internal"},
            auto_submit_for_review=True
        )

        # Approve
        self.service.transition_record(
            "PATH-001",
            TransitionRequest(target_state=ReviewState.APPROVED, analyst_id="analyst@corp.com")
        )

        # Dispatch dry-run Jira
        receipt = self.service.dispatch_record(
            DispatchRequest(item_id="PATH-001", target=DispatchTarget.JIRA, analyst_id="analyst@corp.com", dry_run=True)
        )
        self.assertEqual(receipt.target, DispatchTarget.JIRA)
        self.assertEqual(receipt.status, "DRY_RUN")
        self.assertIn("DRYRUN", receipt.external_id)

        # Dispatch live Mock Export
        mock_receipt = self.service.dispatch_record(
            DispatchRequest(item_id="PATH-001", target=DispatchTarget.MOCK_EXPORT, analyst_id="analyst@corp.com")
        )
        self.assertEqual(mock_receipt.target, DispatchTarget.MOCK_EXPORT)
        self.assertEqual(mock_receipt.status, "SUCCESS")

        # Verify record state transitioned to DISPATCHED
        rec = self.service.get_record("PATH-001")
        self.assertEqual(rec.current_state, ReviewState.DISPATCHED)
        self.assertEqual(len(rec.dispatch_receipts), 2)

        # Verify audit log integrity
        is_valid, err = self.service.verify_audit_log()
        self.assertTrue(is_valid)


class TestDispatchRestAPI(unittest.TestCase):
    """Test FastAPI REST endpoints for Milestone 5."""

    def setUp(self):
        self.client = TestClient(
            app,
            headers={"Authorization": f"Bearer {get_expected_api_token()}"},
        )

    def test_get_signoff_items(self):
        resp = self.client.get("/api/advisory/signoff/items")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("total", data)
        self.assertIn("items", data)
        self.assertGreater(data["total"], 0)

    def test_transition_and_dispatch_flow(self):
        # 1. Fetch an item that is currently in PENDING_REVIEW (or register a fresh test item)
        resp = self.client.get("/api/advisory/signoff/items?state=PENDING_REVIEW")
        items = resp.json().get("items", [])
        if items:
            item_id = items[0]["item_id"]
        else:
            from api.server import dispatch_service
            rec = dispatch_service.register_item(
                item_id="TEST-API-DISPATCH-001",
                item_type=ItemType.FINDING,
                title="API Test Finding for Dispatch",
                severity="HIGH",
                ai_original_remediation="Apply test remediation patch",
                auto_submit_for_review=True
            )
            item_id = rec.item_id

        # 2. Approve item
        trans_payload = {
            "target_state": "APPROVED",
            "analyst_id": "test-analyst@corp.com",
            "notes": "Verified by test suite",
            "edited_remediation": "Updated remediation for testing"
        }
        resp = self.client.post(f"/api/advisory/signoff/{item_id}/transition", json=trans_payload)
        self.assertEqual(resp.status_code, 200)
        item_data = resp.json()
        self.assertEqual(item_data["current_state"], "APPROVED")
        self.assertEqual(item_data["analyst_id"], "test-analyst@corp.com")

        # 3. Dispatch item
        disp_payload = {
            "item_id": item_id,
            "target": "JIRA",
            "analyst_id": "test-analyst@corp.com",
            "dry_run": True
        }
        resp = self.client.post("/api/advisory/dispatch", json=disp_payload)
        self.assertEqual(resp.status_code, 200)
        receipt = resp.json()
        self.assertEqual(receipt["status"], "DRY_RUN")
        self.assertEqual(receipt["target"], "JIRA")

        # 4. Check audit trail
        resp = self.client.get(f"/api/advisory/signoff/audit-trail?item_id={item_id}")
        self.assertEqual(resp.status_code, 200)
        audit_data = resp.json()
        self.assertTrue(audit_data["integrity_verified"])
        self.assertGreater(audit_data["total_events"], 0)
