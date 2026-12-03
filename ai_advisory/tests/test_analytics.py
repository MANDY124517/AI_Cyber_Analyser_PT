"""
Unit and Integration Test Suite for Milestone 6:
Supervised False-Positive Classifier & Posture Drift Analytics.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from ai_advisory.analytics import (
    AnalyticsPipeline,
    PostureDriftTracker,
    SupervisedFPClassifier,
)
from ai_advisory.dispatch.models import ItemType, RejectionReason, ReviewState, SignoffRecord
from ai_advisory.dispatch.service import DispatchService
from ai_advisory.models import Priority
from api.auth import get_expected_api_token


def _make_sample_finding(
    fid: str,
    severity: str = "HIGH",
    cvss: float = 8.0,
    epss: float = 0.5,
    kev: bool = False,
    risk: float = 75.0,
    env: str = "production",
    category: str = "CVE",
    cve_id: str | None = "CVE-2024-0001",
    evidence: dict | None = None,
    timestamp: str = "2026-12-01T10:00:00Z",
) -> dict:
    return {
        "finding": {
            "id": fid,
            "title": f"Finding {fid}",
            "category": category,
            "severity": severity,
            "cve_id": cve_id,
            "cvss_score": cvss,
            "asset": f"{fid.lower()}.corp.internal",
            "discovery_tool": "Trivy" if category == "CVE" else "ZAP",
            "timestamp": timestamp,
            "evidence": evidence if evidence is not None else {"matched_rule": "SIG-1"},
            "metadata": {"environment": env},
        },
        "threat_intel": {
            "epss_score": epss,
            "cisa_kev_listed": kev,
        },
        "prioritization": {
            "composite_risk_score": risk,
            "priority_tier": (
                Priority.P0.tier_label if severity == "CRITICAL"
                else (Priority.P1.tier_label if severity == "HIGH" else Priority.P2.tier_label)
            ),
        },
    }


class TestSupervisedFPClassifier(unittest.TestCase):
    """Tests pure-Python L2 logistic regression FP classifier and cold-start priors."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.model_path = os.path.join(self.temp_dir.name, "fp_model.json")
        self.clf = SupervisedFPClassifier(model_path=self.model_path, min_training_samples=4)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_cold_start_priors_separate_kev_from_staging_low_noise(self) -> None:
        kev_item = _make_sample_finding(
            "KEV-1", severity="CRITICAL", cvss=10.0, epss=0.95, kev=True, risk=95.0, env="production"
        )
        staging_noise = _make_sample_finding(
            "STG-1",
            severity="LOW",
            cvss=2.0,
            epss=0.01,
            kev=False,
            risk=15.0,
            env="staging",
            category="Informational",
            cve_id=None,
            evidence={},
        )

        pred_kev = self.clf.predict_finding(
            kev_item["finding"], kev_item["threat_intel"], kev_item["prioritization"]
        )
        pred_stg = self.clf.predict_finding(
            staging_noise["finding"], staging_noise["threat_intel"], staging_noise["prioritization"]
        )

        self.assertTrue(pred_kev.used_cold_start_prior)
        self.assertEqual(pred_kev.predicted_label, "LIKELY_TRUE_POSITIVE")
        self.assertLess(pred_kev.false_positive_probability, 0.25)

        self.assertEqual(pred_stg.predicted_label, "LIKELY_FALSE_POSITIVE")
        self.assertGreater(pred_stg.false_positive_probability, 0.70)
        self.assertEqual(pred_stg.recommendation, "SUGGEST_SUPPRESSION_REVIEW")
        self.assertGreater(len(pred_stg.top_reasons), 0)

    def test_supervised_training_from_signoff_feedback_and_persistence(self) -> None:
        findings_by_id = {}
        records = []
        for idx in range(4):
            tp_id = f"TP-{idx}"
            fp_id = f"FP-{idx}"
            findings_by_id[tp_id] = _make_sample_finding(
                tp_id, severity="CRITICAL", cvss=9.5, epss=0.85, kev=True, risk=92.0, env="production"
            )
            findings_by_id[fp_id] = _make_sample_finding(
                fp_id,
                severity="LOW",
                cvss=2.2,
                epss=0.02,
                kev=False,
                risk=12.0,
                env="staging",
                category="Banner",
                cve_id=None,
                evidence={},
            )
            records.append(
                SignoffRecord(
                    item_id=tp_id,
                    item_type=ItemType.FINDING,
                    title=tp_id,
                    severity="CRITICAL",
                    current_state=ReviewState.APPROVED,
                    ai_original_remediation="Patch",
                    analyst_id="sec@corp.com",
                )
            )
            records.append(
                SignoffRecord(
                    item_id=fp_id,
                    item_type=ItemType.FINDING,
                    title=fp_id,
                    severity="LOW",
                    current_state=ReviewState.REJECTED,
                    rejection_reason=RejectionReason.FALSE_POSITIVE,
                    ai_original_remediation="Ignore",
                    analyst_id="sec@corp.com",
                )
            )

        metrics = self.clf.train_from_signoffs(records, findings_by_id=findings_by_id)
        self.assertFalse(self.clf.used_cold_start_prior)
        self.assertEqual(self.clf.model_version, "fp-logreg-v1")
        self.assertEqual(metrics.samples_total, 8)
        self.assertEqual(metrics.positive_fp_count, 4)
        self.assertEqual(metrics.negative_tp_count, 4)
        self.assertGreaterEqual(metrics.accuracy, 0.99)
        self.assertLess(metrics.brier_score, 0.15)
        self.assertTrue(os.path.exists(self.model_path))

        # Reload persisted weights into a fresh instance
        reloaded = SupervisedFPClassifier(model_path=self.model_path)
        self.assertFalse(reloaded.used_cold_start_prior)
        self.assertEqual(reloaded.metrics.samples_total, 8)
        fp_pred = reloaded.predict_finding(
            findings_by_id["FP-0"]["finding"],
            findings_by_id["FP-0"]["threat_intel"],
            findings_by_id["FP-0"]["prioritization"],
        )
        tp_pred = reloaded.predict_finding(
            findings_by_id["TP-0"]["finding"],
            findings_by_id["TP-0"]["threat_intel"],
            findings_by_id["TP-0"]["prioritization"],
        )
        self.assertGreater(fp_pred.false_positive_probability, 0.70)
        self.assertLess(tp_pred.false_positive_probability, 0.30)

    def test_xgboost_calibrated_dataframe_training_quality_gate_and_joblib_parity(self) -> None:
        import pandas as pd

        rows = []
        for idx in range(30):
            rows.append({
                "sample_id": f"TP-{idx}",
                "group_key": f"GRP-TP-{idx // 2}",
                "source": "threat_intel_cve",
                "label": 0,
                "sample_weight": 1.0,
                "cvss_score": 8.5 + (idx % 3) * 0.4,
                "epss_score": 0.65 + (idx % 4) * 0.08,
                "epss_percentile": 0.95,
                "cisa_kev_listed": 1,
                "has_exploitdb_poc": 1,
                "is_internet_facing": 1,
                "is_non_prod_env": 0,
                "has_cve": 1,
                "has_payload_evidence": 1,
                "edit_distance_delta": 0.0,
                "category": "CVE",
                "discovery_tool": "Trivy SCA",
            })
            rows.append({
                "sample_id": f"FP-{idx}",
                "group_key": f"GRP-FP-{idx // 2}",
                "source": "threat_intel_cve",
                "label": 1,
                "sample_weight": 1.0,
                "cvss_score": 3.0 + (idx % 3) * 0.4,
                "epss_score": 0.002,
                "epss_percentile": 0.08,
                "cisa_kev_listed": 0,
                "has_exploitdb_poc": 0,
                "is_internet_facing": 0,
                "is_non_prod_env": 1,
                "has_cve": 0,
                "has_payload_evidence": 0,
                "edit_distance_delta": 0.6,
                "category": "Informational",
                "discovery_tool": "ZAP",
            })

        df = pd.DataFrame(rows)
        metrics = self.clf.train_from_dataframe(df, enforce_quality_gate=True, n_splits=5)
        self.assertEqual(metrics.backend, "xgboost_calibrated")
        self.assertIsNotNone(metrics.roc_auc)
        self.assertGreaterEqual(metrics.roc_auc, 0.80)
        self.assertLessEqual(metrics.brier_score, 0.20)
        self.assertTrue(os.path.exists(self.clf.joblib_path))

        # Quality gate blocks uninformative random/noisy data from overwriting model
        bad_df = df.copy()
        bad_df["label"] = [i % 2 for i in range(len(bad_df))]
        bad_df["group_key"] = [f"BAD-{i}" for i in range(len(bad_df))]
        for col in ("cvss_score", "epss_score", "epss_percentile", "cisa_kev_listed", "has_exploitdb_poc", "is_internet_facing", "is_non_prod_env", "has_cve", "has_payload_evidence", "edit_distance_delta"):
            bad_df[col] = 0
        bad_df["category"] = "CVE"
        bad_df["discovery_tool"] = "Scanner"
        with self.assertRaises(ValueError):
            self.clf.train_from_dataframe(bad_df, enforce_quality_gate=True, n_splits=5)

        # Reloaded joblib model matches in-memory predictions within 1e-6
        probe_finding = _make_sample_finding(
            "PROBE-KEV", severity="CRITICAL", cvss=9.5, epss=0.90, kev=True, risk=92.0, env="production"
        )
        pred_mem = self.clf.predict_finding(
            probe_finding["finding"], probe_finding["threat_intel"], probe_finding["prioritization"]
        )
        reloaded = SupervisedFPClassifier(model_path=self.model_path, joblib_path=self.clf.joblib_path)
        pred_disk = reloaded.predict_finding(
            probe_finding["finding"], probe_finding["threat_intel"], probe_finding["prioritization"]
        )
        self.assertAlmostEqual(pred_mem.false_positive_probability, pred_disk.false_positive_probability, delta=1e-6)
        self.assertLess(pred_disk.false_positive_probability, 0.25)

        # Corrupt/unreadable .joblib reverts cleanly to cold-start priors instead of misinterpreting XGB importances
        with open(self.clf.joblib_path, "wb") as f:
            f.write(b"not-a-valid-joblib-pickle")
        fallback_clf = SupervisedFPClassifier(model_path=self.model_path, joblib_path=self.clf.joblib_path)
        self.assertIsNone(fallback_clf._sklearn_pipeline)
        self.assertTrue(fallback_clf.used_cold_start_prior)
        self.assertEqual(fallback_clf.model_version, "fp-coldstart-prior-v1")


class TestPostureDriftTracker(unittest.TestCase):
    """Tests snapshot delta computation, drift classification, and Priority MTTR."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.snap_path = os.path.join(self.temp_dir.name, "snapshots.json")
        self.tracker = PostureDriftTracker(snapshots_path=self.snap_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_snapshot_deltas_and_improving_drift(self) -> None:
        baseline_items = [
            _make_sample_finding("SEC-1", severity="CRITICAL", risk=95.0),
            _make_sample_finding("SEC-2", severity="HIGH", risk=80.0),
            _make_sample_finding("SEC-3", severity="MEDIUM", risk=50.0),
        ]
        current_items = [
            _make_sample_finding("SEC-3", severity="MEDIUM", risk=50.0),
            _make_sample_finding("SEC-4", severity="LOW", risk=20.0),
        ]

        b_snap = self.tracker.capture_snapshot(baseline_items, cluster_count=2, label="v1.0")
        c_snap = self.tracker.capture_snapshot(current_items, cluster_count=1, label="v1.1")

        self.assertEqual(len(self.tracker.list_snapshots()), 2)
        report = self.tracker.analyze_drift(
            current_items=current_items,
            cluster_count=1,
            baseline_id=b_snap.snapshot_id,
            current_id=c_snap.snapshot_id,
        )

        self.assertEqual(report.resolved_ids, ["SEC-1", "SEC-2"])
        self.assertEqual(report.newly_introduced_ids, ["SEC-4"])
        self.assertEqual(report.recurring_ids, ["SEC-3"])
        self.assertEqual(report.net_finding_delta, -1)
        self.assertLess(report.mean_risk_delta, 0.0)
        self.assertEqual(report.drift_direction, "IMPROVING")
        self.assertGreater(report.noise_suppression_rate, 0.0)
        self.assertGreater(report.estimated_analyst_hours_saved, 0.0)

    def test_mttr_grouped_by_priority_enum(self) -> None:
        t0 = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        records = [
            SignoffRecord(
                item_id="P0-ITEM",
                item_type=ItemType.FINDING,
                title="Critical Bug",
                severity="CRITICAL",
                current_state=ReviewState.APPROVED,
                ai_original_remediation="Fix",
                analyst_id="sec@corp.com",
                created_at=t0.isoformat(),
                updated_at=(t0 + timedelta(hours=4)).isoformat(),
                context_metadata={"suggested_priority": Priority.P0.value},
            ),
            SignoffRecord(
                item_id="P1-ITEM",
                item_type=ItemType.FINDING,
                title="High Bug",
                severity="HIGH",
                current_state=ReviewState.APPROVED,
                ai_original_remediation="Fix",
                analyst_id="sec@corp.com",
                created_at=t0.isoformat(),
                updated_at=(t0 + timedelta(hours=12)).isoformat(),
                context_metadata={"suggested_priority": Priority.P1.value},
            ),
        ]

        mttr = PostureDriftTracker.compute_mttr(records, reference_time=t0 + timedelta(hours=24))
        self.assertEqual(mttr.resolved_or_dispatched_count, 2)
        self.assertEqual(mttr.overall_mttr_hours, 8.0)
        self.assertEqual(mttr.by_priority[Priority.P0.value], 4.0)
        self.assertEqual(mttr.by_priority[Priority.P1.value], 12.0)


class TestMilestone6RestAPI(unittest.TestCase):
    """Tests authenticated Milestone 6 REST API endpoints using isolated temp storage."""

    def test_analytics_endpoints_end_to_end(self) -> None:
        import api.server as srv
        from api.server import app

        temp_dir = tempfile.TemporaryDirectory()
        orig_analytics = srv.analytics_pipeline
        orig_dispatch = srv.dispatch_service
        try:
            srv.analytics_pipeline = AnalyticsPipeline(
                classifier=SupervisedFPClassifier(
                    model_path=os.path.join(temp_dir.name, "fp.json"),
                ),
                drift_tracker=PostureDriftTracker(
                    snapshots_path=os.path.join(temp_dir.name, "snaps.json"),
                ),
            )
            srv.dispatch_service = DispatchService(
                storage_path=os.path.join(temp_dir.name, "signoff.json"),
                audit_log_path=os.path.join(temp_dir.name, "audit.jsonl"),
            )

            client = TestClient(
                app,
                headers={"Authorization": f"Bearer {get_expected_api_token()}"},
            )

            # 1. Classifier status & train
            r_status = client.get("/api/analytics/fp-classifier/status")
            self.assertEqual(r_status.status_code, 200)
            self.assertIn("model_version", r_status.json())

            r_train = client.post("/api/analytics/fp-classifier/train")
            self.assertEqual(r_train.status_code, 200)
            self.assertIn("accuracy", r_train.json())

            # 2. Predict batch
            r_pred = client.post("/api/analytics/fp-classifier/predict")
            self.assertEqual(r_pred.status_code, 200)
            pred_body = r_pred.json()
            self.assertGreater(pred_body["total"], 0)
            self.assertIn("false_positive_probability", pred_body["predictions"][0])

            # 3. Capture snapshots & retrieve posture drift
            r_snap = client.post("/api/analytics/posture-drift/snapshot", json={"label": "ci-check"})
            self.assertEqual(r_snap.status_code, 200)
            snap_id = r_snap.json()["snapshot_id"]

            r_snaps = client.get("/api/analytics/posture-drift/snapshots")
            self.assertEqual(r_snaps.status_code, 200)
            self.assertEqual(r_snaps.json()["total"], 1)

            r_drift = client.get(f"/api/analytics/posture-drift?baseline_id={snap_id}")
            self.assertEqual(r_drift.status_code, 200)
            drift_body = r_drift.json()
            self.assertEqual(drift_body["baseline_snapshot_id"], snap_id)
            self.assertEqual(drift_body["drift_direction"], "STABLE")
        finally:
            srv.analytics_pipeline = orig_analytics
            srv.dispatch_service = orig_dispatch
            temp_dir.cleanup()
