"""Orchestration pipeline for Milestone 6 analytics (FP classifier + posture drift)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from ai_advisory.dispatch.models import SignoffRecord
from .dataset_builder import build_training_dataset
from .fp_classifier import SupervisedFPClassifier
from .models import (
    ClassifierMetrics,
    ClassifierStatus,
    DriftSnapshot,
    FalsePositivePrediction,
    PostureDriftReport,
)
from .posture_drift import PostureDriftTracker


class AnalyticsPipeline:
    """Unified orchestrator for supervised FP scoring and release posture drift analytics."""

    def __init__(
        self,
        classifier: Optional[SupervisedFPClassifier] = None,
        drift_tracker: Optional[PostureDriftTracker] = None,
    ) -> None:
        self.classifier = classifier or SupervisedFPClassifier()
        self.drift_tracker = drift_tracker or PostureDriftTracker()

    def train_classifier(
        self,
        signoff_records: Sequence[SignoffRecord],
        findings_by_id: Optional[Mapping[str, Any]] = None,
        use_public_dataset: bool = False,
        training_dir: Optional[str] = None,
        enforce_quality_gate: bool = True,
    ) -> ClassifierMetrics:
        """
        Train FP classifier from analyst sign-off decisions, or combine downloaded public
        datasets with sign-off overrides using calibrated XGBoost when requested.
        """
        if use_public_dataset:
            root = Path(__file__).resolve().parent.parent.parent
            t_dir = Path(training_dir) if training_dir else (root / "data" / "training")
            df, _ = build_training_dataset(
                training_dir=t_dir,
                signoff_records=signoff_records,
                findings_by_id=dict(findings_by_id or {}),
            )
            return self.classifier.train_from_dataframe(
                df,
                enforce_quality_gate=enforce_quality_gate,
            )

        return self.classifier.train_from_signoffs(
            signoff_records=signoff_records,
            findings_by_id=findings_by_id,
        )

    def predict_false_positives(
        self,
        items: Sequence[Any],
        signoff_records: Sequence[SignoffRecord] = (),
    ) -> List[FalsePositivePrediction]:
        """Predict false-positive probabilities across findings."""
        so_map = {r.item_id: r for r in signoff_records}
        return self.classifier.predict_batch(items=items, signoffs_by_id=so_map)

    def classifier_status(self) -> ClassifierStatus:
        """Return model metadata, empirical evaluation metrics, and top weights."""
        return self.classifier.get_status()

    def capture_snapshot(
        self,
        items: Sequence[Any],
        cluster_count: int = 0,
        label: Optional[str] = None,
    ) -> DriftSnapshot:
        """Capture and persist a posture snapshot."""
        return self.drift_tracker.capture_snapshot(
            items=items,
            cluster_count=cluster_count,
            label=label,
        )

    def compute_posture_drift(
        self,
        current_items: Sequence[Any],
        cluster_count: int = 0,
        signoff_records: Sequence[SignoffRecord] = (),
        baseline_id: Optional[str] = None,
        current_id: Optional[str] = None,
    ) -> PostureDriftReport:
        """Compute posture drift report combining snapshot deltas, MTTR, and FP predictions."""
        fp_preds = self.predict_false_positives(current_items, signoff_records=signoff_records)
        return self.drift_tracker.analyze_drift(
            current_items=current_items,
            cluster_count=cluster_count,
            signoff_records=signoff_records,
            fp_predictions=fp_preds,
            baseline_id=baseline_id,
            current_id=current_id,
        )
