"""
Supervised False-Positive Classifier (Milestone 6).
Deterministic L2-regularized Logistic Regression trained on Milestone 5 analyst sign-off
decisions and enriched telemetry features, with explainable per-feature contributions
and a transparent cold-start domain prior fallback.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import tempfile
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ai_advisory.dispatch.models import RejectionReason, ReviewState, SignoffRecord
from .models import (
    ClassifierMetrics,
    ClassifierStatus,
    FalsePositivePrediction,
    FeatureContribution,
)

logger = logging.getLogger("ai_advisory.analytics.fp_classifier")

_FP_REJECTION_REASONS = {
    RejectionReason.FALSE_POSITIVE,
    RejectionReason.DUPLICATE_REPORT,
    RejectionReason.COMPENSATING_CONTROL_ACTIVE,
    RejectionReason.OUT_OF_SCOPE,
}

_NON_PROD_HINTS = ("staging", "stage", "dev", "development", "qa", "test", "sandbox", "local")
_EVIDENCE_PROOF_KEYS = (
    "payload",
    "payload_sent",
    "reflection_snippet",
    "server_log_snippet",
    "matched_rule",
    "request_header",
    "stack_trace",
    "missing_auth_check",
    "response_body_sample",
    "outbound_connection_attempt",
)

COLD_START_BIAS: float = -0.35
COLD_START_WEIGHTS: Dict[str, float] = {
    "cvss_norm": -0.80,
    "epss_score": -2.20,
    "cisa_kev_listed": -2.80,
    "composite_risk_norm": -0.90,
    "is_severity_crit_high": -0.70,
    "is_low_or_info_sev": 1.20,
    "is_non_prod_env": 1.10,
    "has_cve": -0.40,
    "has_payload_evidence": -0.80,
    "human_heavy_edit_ratio": 0.50,
}


def _sigmoid(z: float) -> float:
    """Numerically bounded logistic sigmoid."""
    clamped = max(-30.0, min(30.0, z))
    return 1.0 / (1.0 + math.exp(-clamped))


def _coerce_dict(obj: Any) -> Dict[str, Any]:
    """Convert a Pydantic model or dict-like object into a plain dictionary."""
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    return {}


def _unpack_item(item: Any) -> Tuple[Any, Optional[Mapping[str, Any]], Optional[Mapping[str, Any]]]:
    """Extract (finding, threat_intel, prioritization) from EnrichedFinding objects or dicts."""
    if isinstance(item, dict) and "finding" in item and isinstance(item["finding"], (dict, object)):
        return item["finding"], item.get("threat_intel"), item.get("prioritization")
    if hasattr(item, "finding"):
        return item.finding, getattr(item, "threat_intel", None), getattr(item, "prioritization", None)
    return item, getattr(item, "threat_intel", None), getattr(item, "prioritization", None)


_NUMERIC_DF_COLUMNS: Tuple[str, ...] = (
    "cvss_score",
    "epss_score",
    "epss_percentile",
    "cisa_kev_listed",
    "has_exploitdb_poc",
    "is_internet_facing",
    "is_non_prod_env",
    "has_cve",
    "has_payload_evidence",
    "edit_distance_delta",
)
_CATEGORICAL_DF_COLUMNS: Tuple[str, ...] = ("category", "discovery_tool")


class SupervisedFPClassifier:
    """
    Supervised ML classifier predicting false-positive / suppressible findings.
    Supports full scikit-learn + XGBoost calibrated pipelines (persisted via joblib)
    with a pure-Python L2 logistic regression and cold-start domain prior fallback.
    """

    def __init__(
        self,
        model_path: Optional[str] = None,
        joblib_path: Optional[str] = None,
        min_training_samples: int = 4,
    ) -> None:
        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
        if model_path:
            self.model_path = model_path
            self.joblib_path = joblib_path or os.path.join(
                os.path.dirname(os.path.abspath(model_path)),
                "fp_classifier.joblib",
            )
        else:
            self.model_path = os.path.join(root_dir, "logs", "fp_model.json")
            self.joblib_path = joblib_path or os.path.join(root_dir, "logs", "models", "fp_classifier.joblib")

        self.min_training_samples = min_training_samples
        self._lock = threading.RLock()
        self.model_version: str = "fp-coldstart-prior-v1"
        self.used_cold_start_prior: bool = True
        self.bias: float = COLD_START_BIAS
        self.weights: Dict[str, float] = dict(COLD_START_WEIGHTS)
        self.metrics: ClassifierMetrics = ClassifierMetrics()
        self._sklearn_pipeline: Any = None
        self._sklearn_feature_directions: Dict[str, float] = {}
        self._joblib_sha256: Optional[str] = None
        self._joblib_hmac_sha256: Optional[str] = None
        self._load_model()

    @staticmethod
    def _model_hmac_key() -> bytes:
        """Return signing key for local joblib artifact integrity verification."""
        secret = (
            os.getenv("FP_MODEL_SIGNING_KEY", "").strip()
            or os.getenv("SESSION_SIGNING_SECRET", "").strip()
            or os.getenv("API_AUTH_TOKEN", "").strip()
            or "cybertriage-local-ml-integrity-v1"
        )
        return hashlib.sha256(f"fp-joblib:{secret}".encode("utf-8")).digest()

    @classmethod
    def _compute_artifact_digests(cls, path: str) -> Tuple[str, str]:
        """Compute (sha256_hex, hmac_sha256_hex) over an artifact file on disk."""
        with open(path, "rb") as f:
            raw = f.read()
        sha = hashlib.sha256(raw).hexdigest()
        sig = hmac.new(cls._model_hmac_key(), raw, hashlib.sha256).hexdigest()
        return sha, sig

    def _load_model(self) -> None:
        """Load persisted JSON metadata and HMAC-verified sklearn/joblib pipeline."""
        with self._lock:
            expected_sha: Optional[str] = None
            expected_hmac: Optional[str] = None
            if os.path.exists(self.model_path):
                try:
                    with open(self.model_path, "r", encoding="utf-8") as f:
                        payload = json.load(f)
                    self.model_version = str(payload.get("model_version", self.model_version))
                    self.used_cold_start_prior = bool(payload.get("used_cold_start_prior", True))
                    self.bias = float(payload.get("bias", COLD_START_BIAS))
                    raw_weights = payload.get("weights", {})
                    if isinstance(raw_weights, dict):
                        self.weights = {str(k): float(v) for k, v in raw_weights.items()}
                    raw_dirs = payload.get("feature_directions", {})
                    if isinstance(raw_dirs, dict):
                        self._sklearn_feature_directions = {str(k): float(v) for k, v in raw_dirs.items()}
                    if isinstance(payload.get("metrics"), dict):
                        self.metrics = ClassifierMetrics.model_validate(payload["metrics"])
                    expected_sha = payload.get("joblib_sha256")
                    expected_hmac = payload.get("joblib_hmac_sha256")
                    self._joblib_sha256 = str(expected_sha) if expected_sha else None
                    self._joblib_hmac_sha256 = str(expected_hmac) if expected_hmac else None
                except Exception as e:
                    logger.warning(f"Failed to load persisted FP classifier from {self.model_path}: {e}")

            if os.path.exists(self.joblib_path):
                try:
                    actual_sha, actual_hmac = self._compute_artifact_digests(self.joblib_path)
                    allow_unsigned = os.getenv("ALLOW_UNSIGNED_JOBLIB", "false").strip().lower() in {"1", "true", "yes"}
                    verified = False
                    if expected_hmac and hmac.compare_digest(actual_hmac, str(expected_hmac)):
                        verified = True
                    elif expected_sha and hmac.compare_digest(actual_sha, str(expected_sha)) and not expected_hmac:
                        verified = True
                    elif allow_unsigned and not expected_sha and not expected_hmac:
                        verified = True

                    if not verified:
                        raise PermissionError(
                            f"Refusing to deserialize unverified/tampered joblib model at {self.joblib_path}"
                        )

                    import joblib

                    self._sklearn_pipeline = joblib.load(self.joblib_path)
                except Exception as e:
                    logger.warning(f"Could not load sklearn/joblib pipeline from {self.joblib_path}: {e}")
                    self._sklearn_pipeline = None

            if (
                self._sklearn_pipeline is None
                and (
                    self.metrics.backend != "pure_python_logreg"
                    or "xgb" in self.model_version
                    or "sklearn" in self.model_version
                )
            ):
                self.model_version = "fp-coldstart-prior-v1"
                self.used_cold_start_prior = True
                self.bias = COLD_START_BIAS
                self.weights = dict(COLD_START_WEIGHTS)
                self._sklearn_feature_directions = {}

    def _save_model(self) -> None:
        """Atomically persist metadata JSON and weights to disk."""
        abs_path = os.path.abspath(self.model_path)
        parent_dir = os.path.dirname(abs_path)
        os.makedirs(parent_dir, exist_ok=True)
        with self._lock:
            tmp_path: Optional[str] = None
            try:
                payload = {
                    "model_version": self.model_version,
                    "used_cold_start_prior": self.used_cold_start_prior,
                    "bias": self.bias,
                    "weights": self.weights,
                    "feature_directions": self._sklearn_feature_directions,
                    "metrics": self.metrics.model_dump(),
                    "joblib_sha256": self._joblib_sha256,
                    "joblib_hmac_sha256": self._joblib_hmac_sha256,
                }
                fd, tmp_path = tempfile.mkstemp(prefix=".fp_model_", suffix=".tmp", dir=parent_dir)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, abs_path)
                tmp_path = None
            except Exception as e:
                logger.error(f"Failed to save FP classifier model: {e}")
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

    def _save_joblib_pipeline(self, pipeline_obj: Any) -> None:
        """Atomically persist trained scikit-learn Pipeline artifact using joblib."""
        import joblib

        abs_path = os.path.abspath(self.joblib_path)
        parent_dir = os.path.dirname(abs_path)
        os.makedirs(parent_dir, exist_ok=True)
        tmp_path: Optional[str] = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".fp_clf_", suffix=".joblib.tmp", dir=parent_dir)
            os.close(fd)
            joblib.dump(pipeline_obj, tmp_path)
            os.replace(tmp_path, abs_path)
            tmp_path = None
            self._joblib_sha256, self._joblib_hmac_sha256 = self._compute_artifact_digests(abs_path)
        except Exception:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    @staticmethod
    def extract_features(
        finding: Any,
        threat_intel: Optional[Mapping[str, Any]] = None,
        prioritization: Optional[Mapping[str, Any]] = None,
        signoff: Optional[SignoffRecord] = None,
    ) -> Dict[str, float]:
        """Extract normalized deterministic feature vector from finding + enrichment telemetry."""
        f_dict = _coerce_dict(finding)
        intel = dict(threat_intel or {})
        prio = dict(prioritization or {})

        severity = str(f_dict.get("severity") or "MEDIUM").strip().upper()
        cvss_raw = f_dict.get("cvss_score")
        if cvss_raw is None:
            cvss_default = {"CRITICAL": 9.2, "HIGH": 7.8, "MEDIUM": 5.3, "LOW": 2.5, "INFORMATIONAL": 0.0}
            cvss_val = cvss_default.get(severity, 5.0)
        else:
            cvss_val = float(cvss_raw)

        epss_val = float(intel.get("epss_score") or 0.0)
        kev_flag = 1.0 if intel.get("cisa_kev_listed") else 0.0
        comp_risk = float(prio.get("composite_risk_score") if prio.get("composite_risk_score") is not None else (cvss_val * 10.0))

        metadata = _coerce_dict(f_dict.get("metadata"))
        env = str(metadata.get("environment") or "production").strip().lower()
        asset_str = str(f_dict.get("asset") or "").strip().lower()
        is_non_prod = 1.0 if any(h in env or h in asset_str for h in _NON_PROD_HINTS) else 0.0

        evidence = _coerce_dict(f_dict.get("evidence"))
        has_evidence = 1.0 if any(
            k in evidence or any(proof_k in str(k).lower() for proof_k in _EVIDENCE_PROOF_KEYS)
            for k in evidence
        ) and len(evidence) > 0 else 0.0

        edit_delta = 0.0
        if signoff and signoff.edit_distance_ratio is not None:
            edit_delta = max(0.0, min(1.0, 1.0 - float(signoff.edit_distance_ratio)))

        features: Dict[str, float] = {
            "cvss_norm": max(0.0, min(1.0, cvss_val / 10.0)),
            "epss_score": max(0.0, min(1.0, epss_val)),
            "cisa_kev_listed": kev_flag,
            "composite_risk_norm": max(0.0, min(1.0, comp_risk / 100.0)),
            "is_severity_crit_high": 1.0 if severity in ("CRITICAL", "HIGH") else 0.0,
            "is_low_or_info_sev": 1.0 if severity in ("LOW", "INFORMATIONAL") else 0.0,
            "is_non_prod_env": is_non_prod,
            "has_cve": 1.0 if f_dict.get("cve_id") else 0.0,
            "has_payload_evidence": has_evidence,
            "human_heavy_edit_ratio": edit_delta,
        }

        category = str(f_dict.get("category") or "").strip().lower()
        if category:
            features[f"cat:{category}"] = 1.0

        tool = str(f_dict.get("discovery_tool") or "").strip().lower()
        if tool:
            features[f"tool:{tool}"] = 1.0

        return features

    @staticmethod
    def extract_tabular_row(
        finding: Any,
        threat_intel: Optional[Mapping[str, Any]] = None,
        prioritization: Optional[Mapping[str, Any]] = None,
        signoff: Optional[SignoffRecord] = None,
    ) -> Dict[str, Any]:
        """Build a 12-feature dictionary matching the tabular ML training DataFrame schema."""
        f_dict = _coerce_dict(finding)
        intel = dict(threat_intel or {})
        feats = SupervisedFPClassifier.extract_features(
            f_dict,
            threat_intel=intel,
            prioritization=prioritization,
            signoff=signoff,
        )
        asset_str = str(f_dict.get("asset") or "").lower()
        is_internet = 0 if (feats["is_non_prod_env"] or any(d in asset_str for d in (".internal", ".corp", ".local"))) else 1
        return {
            "cvss_score": round(feats["cvss_score"] if "cvss_score" in feats else feats["cvss_norm"] * 10.0, 2),
            "epss_score": feats["epss_score"],
            "epss_percentile": float(intel.get("epss_percentile") or 0.0),
            "cisa_kev_listed": int(feats["cisa_kev_listed"]),
            "has_exploitdb_poc": int(intel.get("cisa_kev_listed") or intel.get("has_exploitdb_poc") or 0),
            "is_internet_facing": is_internet,
            "is_non_prod_env": int(feats["is_non_prod_env"]),
            "has_cve": int(feats["has_cve"]),
            "has_payload_evidence": int(feats["has_payload_evidence"]),
            "edit_distance_delta": feats["human_heavy_edit_ratio"],
            "category": str(f_dict.get("category") or "General"),
            "discovery_tool": str(f_dict.get("discovery_tool") or "Security Scanner"),
        }

    @staticmethod
    def label_from_signoff(record: SignoffRecord) -> Optional[int]:
        """
        Convert a Milestone 5 SignoffRecord into a supervised binary label.
        Returns:
            1 for suppressible false positives / duplicates / compensating controls.
            0 for analyst-approved or dispatched actionable findings.
            None for pending/draft or non-FP risk-accepted records.
        """
        if record.current_state in (ReviewState.APPROVED, ReviewState.DISPATCHED):
            return 0
        if record.current_state == ReviewState.REJECTED:
            if record.rejection_reason in _FP_REJECTION_REASONS:
                return 1
        return None

    def fit(
        self,
        samples: Sequence[Tuple[Dict[str, float], int]],
        learning_rate: float = 0.40,
        l2_reg: float = 0.08,
        epochs: int = 400,
    ) -> ClassifierMetrics:
        """
        Fit L2-regularized logistic regression weights on labeled feature dictionaries.
        Falls back to cold-start priors if samples lack minimum size or class diversity.
        """
        with self._lock:
            n = len(samples)
            pos_count = sum(1 for _, y in samples if y == 1)
            neg_count = n - pos_count

            if n < self.min_training_samples or pos_count == 0 or neg_count == 0:
                self._sklearn_pipeline = None
                self.model_version = "fp-coldstart-prior-v1"
                self.used_cold_start_prior = True
                self.bias = COLD_START_BIAS
                self.weights = dict(COLD_START_WEIGHTS)
                self.metrics = self._evaluate_samples(samples, pos_count, neg_count)
                self._save_model()
                return self.metrics

            # Collect sorted vocabulary across all samples
            vocab = sorted({feat for feats, _ in samples for feat in feats.keys()})
            weights = {feat: 0.0 for feat in vocab}
            bias = 0.0

            # Full-batch deterministic gradient descent
            inv_n = 1.0 / float(n)
            for _ in range(epochs):
                grad_b = 0.0
                grad_w = {feat: 0.0 for feat in vocab}
                for feats, y in samples:
                    z = bias + sum(weights[f] * v for f, v in feats.items() if f in weights)
                    err = _sigmoid(z) - float(y)
                    grad_b += err
                    for f, v in feats.items():
                        grad_w[f] += err * v

                bias -= learning_rate * (grad_b * inv_n)
                for f in vocab:
                    reg_term = l2_reg * weights[f]
                    weights[f] -= learning_rate * ((grad_w[f] * inv_n) + reg_term)

            self._sklearn_pipeline = None
            self.bias = round(bias, 6)
            self.weights = {f: round(w, 6) for f, w in weights.items() if abs(w) > 1e-6}
            self.used_cold_start_prior = False
            self.model_version = "fp-logreg-v1"
            self.metrics = self._evaluate_samples(samples, pos_count, neg_count)
            self._save_model()
            return self.metrics

    @staticmethod
    def _build_sklearn_pipeline(cal_cv: int = 3) -> Tuple[Any, str]:
        """Construct scikit-learn ColumnTransformer + calibrated XGBoost (or HistGB) pipeline."""
        from sklearn.calibration import CalibratedClassifierCV
        from sklearn.compose import ColumnTransformer
        from sklearn.impute import SimpleImputer
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import OneHotEncoder, StandardScaler

        numeric_tf = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ])
        cat_tf = OneHotEncoder(handle_unknown="ignore", sparse_output=False)
        preprocessor = ColumnTransformer([
            ("num", numeric_tf, list(_NUMERIC_DF_COLUMNS)),
            ("cat", cat_tf, list(_CATEGORICAL_DF_COLUMNS)),
        ])

        try:
            from xgboost import XGBClassifier

            base_est = XGBClassifier(
                n_estimators=120,
                max_depth=4,
                learning_rate=0.08,
                subsample=0.9,
                colsample_bytree=0.9,
                reg_lambda=1.5,
                eval_metric="logloss",
                random_state=42,
            )
            backend_name = "xgboost_calibrated"
        except ImportError:
            from sklearn.ensemble import HistGradientBoostingClassifier

            base_est = HistGradientBoostingClassifier(
                max_iter=120,
                max_depth=4,
                learning_rate=0.08,
                random_state=42,
            )
            backend_name = "sklearn_histgb_calibrated"

        calibrated = CalibratedClassifierCV(
            estimator=base_est,
            method="sigmoid",
            cv=max(2, cal_cv),
        )
        pipeline = Pipeline([
            ("prep", preprocessor),
            ("clf", calibrated),
        ])
        return pipeline, backend_name

    def train_from_dataframe(
        self,
        df: Any,
        enforce_quality_gate: bool = True,
        min_roc_auc: float = 0.80,
        max_brier_score: float = 0.20,
        n_splits: int = 5,
    ) -> ClassifierMetrics:
        """
        Train calibrated XGBoost / scikit-learn pipeline using StratifiedGroupKFold
        cross-validation, enforce deployment quality gates, and persist via joblib.
        """
        import numpy as np
        import pandas as pd
        from sklearn.metrics import (
            accuracy_score,
            brier_score_loss,
            f1_score,
            precision_score,
            recall_score,
            roc_auc_score,
        )
        from sklearn.model_selection import StratifiedGroupKFold

        if not isinstance(df, pd.DataFrame):
            df = pd.DataFrame(df)
        if df.empty or "label" not in df.columns:
            raise ValueError("Training DataFrame must be non-empty and contain a 'label' column.")

        feature_cols = list(_NUMERIC_DF_COLUMNS) + list(_CATEGORICAL_DF_COLUMNS)
        missing_cols = [c for c in feature_cols if c not in df.columns]
        if missing_cols:
            raise ValueError(f"Training DataFrame missing required columns: {missing_cols}")

        X = df[feature_cols].copy()
        y = df["label"].astype(int).to_numpy()
        groups = (
            df["group_key"].astype(str).to_numpy()
            if "group_key" in df.columns
            else np.arange(len(df)).astype(str)
        )
        weights_arr = (
            df["sample_weight"].astype(float).to_numpy()
            if "sample_weight" in df.columns
            else np.ones(len(df), dtype=float)
        )

        pos_count = int((y == 1).sum())
        neg_count = int((y == 0).sum())
        unique_group_count = int(len(set(groups)))
        if pos_count < 2 or neg_count < 2 or unique_group_count < 2:
            raise ValueError("Need at least 2 samples per class and 2 unique groups for CV training.")

        actual_splits = max(2, min(n_splits, pos_count, neg_count, unique_group_count))
        sgkf = StratifiedGroupKFold(n_splits=actual_splits)
        oof_probs = np.zeros(len(y), dtype=float)
        backend_name = "xgboost_calibrated"

        for train_idx, val_idx in sgkf.split(X, y, groups):
            y_tr = y[train_idx]
            min_tr_cls = min(int((y_tr == 0).sum()), int((y_tr == 1).sum()))
            cal_cv = max(2, min(3, min_tr_cls))
            fold_pipe, backend_name = self._build_sklearn_pipeline(cal_cv=cal_cv)
            fold_pipe.fit(X.iloc[train_idx], y_tr, clf__sample_weight=weights_arr[train_idx])
            oof_probs[val_idx] = fold_pipe.predict_proba(X.iloc[val_idx])[:, 1]

        oof_preds = (oof_probs >= 0.5).astype(int)
        acc = float(accuracy_score(y, oof_preds))
        prec = float(precision_score(y, oof_preds, zero_division=0))
        rec = float(recall_score(y, oof_preds, zero_division=0))
        f1 = float(f1_score(y, oof_preds, zero_division=0))
        brier = float(brier_score_loss(y, oof_probs))
        auc = float(roc_auc_score(y, oof_probs))

        if enforce_quality_gate and (auc < min_roc_auc or brier > max_brier_score):
            raise ValueError(
                f"Trained model failed quality gate (ROC-AUC={auc:.4f} < {min_roc_auc}, "
                f"Brier={brier:.4f} > {max_brier_score}); keeping previous active model."
            )

        min_full_cls = min(pos_count, neg_count)
        final_pipe, backend_name = self._build_sklearn_pipeline(cal_cv=max(2, min(3, min_full_cls)))
        final_pipe.fit(X, y, clf__sample_weight=weights_arr)

        # Extract normalized feature importances & class-correlation direction signs
        feat_weights: Dict[str, float] = {}
        try:
            prep = final_pipe.named_steps["prep"]
            clf = final_pipe.named_steps["clf"]
            out_names = prep.get_feature_names_out()
            imp_arrays = [
                c.estimator.feature_importances_
                for c in clf.calibrated_classifiers_
                if hasattr(c.estimator, "feature_importances_")
            ]
            if imp_arrays:
                mean_imp = np.mean(imp_arrays, axis=0)
                grouped_imp: Dict[str, float] = {}
                for raw_name, imp_val in zip(out_names, mean_imp):
                    if raw_name.startswith("num__"):
                        base = raw_name[5:]
                    elif raw_name.startswith("cat__"):
                        rest = raw_name[5:]
                        base = "category" if rest.startswith("category_") else "discovery_tool"
                    else:
                        base = raw_name
                    grouped_imp[base] = grouped_imp.get(base, 0.0) + float(imp_val)

                # Assign signed direction by empirical correlation with label y
                y_centered = y.astype(float) - float(y.mean())
                for num_col in _NUMERIC_DF_COLUMNS:
                    col_vals = X[num_col].fillna(0.0).astype(float).to_numpy()
                    col_centered = col_vals - float(col_vals.mean())
                    denom = float(np.linalg.norm(col_centered) * np.linalg.norm(y_centered))
                    sign = 1.0 if denom > 0 and float(np.dot(col_centered, y_centered)) >= 0 else -1.0
                    feat_weights[num_col] = round(sign * grouped_imp.get(num_col, 0.0), 4)
                for cat_col in _CATEGORICAL_DF_COLUMNS:
                    if cat_col in grouped_imp:
                        feat_weights[cat_col] = round(grouped_imp[cat_col], 4)
        except Exception as exc:
            logger.warning(f"Could not extract XGBoost feature importances cleanly: {exc}")

        metrics = ClassifierMetrics(
            samples_total=int(len(y)),
            positive_fp_count=pos_count,
            negative_tp_count=neg_count,
            accuracy=round(acc, 4),
            precision=round(prec, 4),
            recall=round(rec, 4),
            f1_score=round(f1, 4),
            brier_score=round(brier, 4),
            roc_auc=round(auc, 4),
            backend=backend_name,
            trained_at=datetime.now(timezone.utc).isoformat(),
        )

        with self._lock:
            self._save_joblib_pipeline(final_pipe)
            self._sklearn_pipeline = final_pipe
            self._sklearn_feature_directions = feat_weights
            if feat_weights:
                self.weights = feat_weights
            self.used_cold_start_prior = False
            self.model_version = f"fp-{backend_name}-v1"
            self.metrics = metrics
            self._save_model()
            return metrics

    def train_from_dataset_csv(
        self,
        csv_path: str,
        enforce_quality_gate: bool = True,
    ) -> ClassifierMetrics:
        """Load built training CSV and fit calibrated scikit-learn / XGBoost pipeline."""
        import pandas as pd

        df = pd.read_csv(csv_path)
        return self.train_from_dataframe(df, enforce_quality_gate=enforce_quality_gate)

    def _evaluate_samples(
        self,
        samples: Sequence[Tuple[Dict[str, float], int]],
        pos_count: int,
        neg_count: int,
    ) -> ClassifierMetrics:
        """Evaluate accuracy, precision, recall, F1, and Brier score on given samples."""
        if not samples:
            return ClassifierMetrics(samples_total=0, positive_fp_count=0, negative_tp_count=0)

        tp = fp = fn = correct = 0
        brier_sum = 0.0
        for feats, y in samples:
            prob = self._predict_prob(feats)
            pred = 1 if prob >= 0.5 else 0
            if pred == y:
                correct += 1
            if pred == 1 and y == 1:
                tp += 1
            elif pred == 1 and y == 0:
                fp += 1
            elif pred == 0 and y == 1:
                fn += 1
            brier_sum += (prob - float(y)) ** 2

        total = len(samples)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        return ClassifierMetrics(
            samples_total=total,
            positive_fp_count=pos_count,
            negative_tp_count=neg_count,
            accuracy=round(correct / total, 4),
            precision=round(precision, 4),
            recall=round(recall, 4),
            f1_score=round(f1, 4),
            brier_score=round(brier_sum / total, 4),
            trained_at=datetime.now(timezone.utc).isoformat(),
        )

    def _predict_prob(self, features: Mapping[str, float]) -> float:
        """Compute calibrated logistic probability for a feature dictionary."""
        z = self.bias + sum(self.weights.get(k, 0.0) * v for k, v in features.items())
        return _sigmoid(z)

    def train_from_signoffs(
        self,
        signoff_records: Sequence[SignoffRecord],
        findings_by_id: Optional[Mapping[str, Any]] = None,
        extra_labeled_samples: Optional[Sequence[Tuple[Dict[str, float], int]]] = None,
    ) -> ClassifierMetrics:
        """
        Build labeled feature samples from Milestone 5 SignoffRecords (matched against
        findings or record.context_metadata) and fit the classifier.
        """
        findings_lookup = findings_by_id or {}
        training_samples: List[Tuple[Dict[str, float], int]] = []

        for rec in signoff_records:
            label = self.label_from_signoff(rec)
            if label is None:
                continue

            item = findings_lookup.get(rec.item_id)
            if item is not None:
                f_obj, intel, prio = _unpack_item(item)
            else:
                meta = rec.context_metadata or {}
                f_obj = {
                    "id": rec.item_id,
                    "title": rec.title,
                    "severity": rec.severity,
                    "category": meta.get("category", ""),
                    "asset": meta.get("asset", ""),
                    "cve_id": meta.get("cve_id"),
                    "endpoint": meta.get("endpoint"),
                    "component": meta.get("component"),
                }
                intel = {
                    "epss_score": meta.get("epss_score"),
                    "cisa_kev_listed": meta.get("cisa_kev_listed", False),
                }
                prio = {"composite_risk_score": meta.get("composite_risk_score")}

            feats = self.extract_features(f_obj, threat_intel=intel, prioritization=prio, signoff=rec)
            training_samples.append((feats, label))

        if extra_labeled_samples:
            training_samples.extend(extra_labeled_samples)

        return self.fit(training_samples)

    def predict_finding(
        self,
        finding: Any,
        threat_intel: Optional[Mapping[str, Any]] = None,
        prioritization: Optional[Mapping[str, Any]] = None,
        signoff: Optional[SignoffRecord] = None,
    ) -> FalsePositivePrediction:
        """Predict false-positive probability and surface top feature drivers."""
        with self._lock:
            f_dict = _coerce_dict(finding)
            fid = str(f_dict.get("id") or "UNKNOWN")

            contributions: List[FeatureContribution] = []
            if self._sklearn_pipeline is not None:
                import pandas as pd

                tab_row = self.extract_tabular_row(
                    f_dict,
                    threat_intel=threat_intel,
                    prioritization=prioritization,
                    signoff=signoff,
                )
                row_df = pd.DataFrame([tab_row])
                prob = round(float(self._sklearn_pipeline.predict_proba(row_df)[0][1]), 4)
                for name in _NUMERIC_DF_COLUMNS:
                    weight = float(self.weights.get(name, 0.0))
                    val = float(tab_row[name])
                    norm_val = (val / 10.0) if name == "cvss_score" else val
                    contrib = weight * (norm_val if norm_val != 0.0 else -0.25)
                    if abs(weight) > 1e-4:
                        contributions.append(
                            FeatureContribution(
                                feature_name=name,
                                feature_value=round(val, 4),
                                weight=round(weight, 4),
                                contribution=round(contrib, 4),
                            )
                        )
            else:
                feats = self.extract_features(
                    f_dict,
                    threat_intel=threat_intel,
                    prioritization=prioritization,
                    signoff=signoff,
                )
                prob = round(self._predict_prob(feats), 4)
                for name, val in feats.items():
                    weight = self.weights.get(name, 0.0)
                    contrib = weight * val
                    if abs(contrib) > 1e-4:
                        contributions.append(
                            FeatureContribution(
                                feature_name=name,
                                feature_value=round(val, 4),
                                weight=round(weight, 4),
                                contribution=round(contrib, 4),
                            )
                        )

            confidence = round(min(1.0, abs(prob - 0.5) * 2.0), 4)

            if prob >= 0.70:
                label = "LIKELY_FALSE_POSITIVE"
                rec_action = "SUGGEST_SUPPRESSION_REVIEW"
            elif prob <= 0.35:
                label = "LIKELY_TRUE_POSITIVE"
                rec_action = "PRIORITY_ESCALATION" if prob <= 0.15 else "STANDARD_TRIAGE"
            else:
                label = "UNCERTAIN"
                rec_action = "STANDARD_TRIAGE"

            contributions.sort(key=lambda c: abs(c.contribution), reverse=True)

            return FalsePositivePrediction(
                finding_id=fid,
                false_positive_probability=prob,
                predicted_label=label,
                confidence=confidence,
                model_version=self.model_version,
                training_samples_count=self.metrics.samples_total,
                used_cold_start_prior=self.used_cold_start_prior,
                top_reasons=contributions[:4],
                recommendation=rec_action,
            )

    def predict_batch(
        self,
        items: Sequence[Any],
        signoffs_by_id: Optional[Mapping[str, SignoffRecord]] = None,
    ) -> List[FalsePositivePrediction]:
        """Run predictions over a sequence of EnrichedFinding or finding dicts."""
        so_map = signoffs_by_id or {}
        preds: List[FalsePositivePrediction] = []
        for item in items:
            f_obj, intel, prio = _unpack_item(item)
            f_dict = _coerce_dict(f_obj)
            fid = str(f_dict.get("id") or "")
            preds.append(
                self.predict_finding(
                    f_obj,
                    threat_intel=intel,
                    prioritization=prio,
                    signoff=so_map.get(fid),
                )
            )
        preds.sort(key=lambda p: p.false_positive_probability, reverse=True)
        return preds

    def get_status(self) -> ClassifierStatus:
        """Return current classifier status, metrics, and top learned weights."""
        with self._lock:
            sorted_weights = dict(
                sorted(self.weights.items(), key=lambda kv: abs(kv[1]), reverse=True)
            )
            return ClassifierStatus(
                model_version=self.model_version,
                used_cold_start_prior=self.used_cold_start_prior,
                metrics=self.metrics,
                feature_weights=sorted_weights,
            )
