"""
Posture Drift & MTTR Analytics Engine (Milestone 6).
Tracks timestamped inventory snapshots across scan cycles, computes release-over-release
finding and risk deltas, and measures MTTR segmented by Priority enum tiers.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from ai_advisory.dispatch.models import ReviewState, SignoffRecord
from ai_advisory.models import Priority
from .models import (
    DriftSnapshot,
    FalsePositivePrediction,
    MTTRBreakdown,
    PostureDriftReport,
)

logger = logging.getLogger("ai_advisory.analytics.posture_drift")

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    """Parse an ISO 8601 timestamp string into an aware UTC datetime."""
    if not ts or not isinstance(ts, str):
        return None
    normalized = ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _coerce_finding_fields(item: Any) -> Dict[str, Any]:
    """Extract finding dict, prioritization dict, threat_intel dict, and analysis Priority."""
    if hasattr(item, "finding"):
        f_obj = item.finding
        f_dict = f_obj.model_dump() if hasattr(f_obj, "model_dump") else dict(f_obj)
        prio = getattr(item, "prioritization", None) or {}
        intel = getattr(item, "threat_intel", None) or {}
        analysis = getattr(item, "analysis", None)
        suggested_prio = getattr(analysis, "suggested_priority", None) if analysis else None
    elif isinstance(item, dict):
        f_dict = item.get("finding") if isinstance(item.get("finding"), dict) else item
        prio = item.get("prioritization") or {}
        intel = item.get("threat_intel") or {}
        suggested_prio = None
    else:
        f_dict = item.model_dump() if hasattr(item, "model_dump") else {}
        prio = {}
        intel = {}
        suggested_prio = None

    return {
        "finding": f_dict,
        "prioritization": prio,
        "threat_intel": intel,
        "suggested_priority": suggested_prio,
    }


def _resolve_priority(
    suggested_prio: Any,
    prio_dict: Mapping[str, Any],
    severity: str,
) -> Priority:
    """Resolve deterministic Priority enum member from analysis, SSVC tier, or severity."""
    if isinstance(suggested_prio, Priority):
        return suggested_prio
    if suggested_prio is not None:
        return Priority.from_str(suggested_prio)
    tier = prio_dict.get("priority_tier")
    if tier:
        return Priority.from_str(tier)
    return Priority.from_str(severity, default=Priority.P2)


class PostureDriftTracker:
    """Tracks historical security posture snapshots, deltas, MTTR, and alert noise savings."""

    def __init__(self, snapshots_path: Optional[str] = None) -> None:
        if snapshots_path:
            self.snapshots_path = snapshots_path
        else:
            root_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
            self.snapshots_path = os.path.join(root_dir, "logs", "posture_snapshots.json")

        self._lock = threading.RLock()
        self._snapshots: List[DriftSnapshot] = []
        self._load_snapshots()

    def _load_snapshots(self) -> None:
        """Load snapshot history from disk."""
        with self._lock:
            if not os.path.exists(self.snapshots_path):
                return
            try:
                with open(self.snapshots_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                self._snapshots = [DriftSnapshot.model_validate(entry) for entry in raw]
            except Exception as e:
                logger.warning(f"Could not load posture snapshots from {self.snapshots_path}: {e}")

    def _save_snapshots(self) -> None:
        """Persist snapshot history atomically."""
        abs_path = os.path.abspath(self.snapshots_path)
        parent_dir = os.path.dirname(abs_path)
        os.makedirs(parent_dir, exist_ok=True)
        with self._lock:
            tmp_path: Optional[str] = None
            try:
                data = [s.model_dump() for s in self._snapshots]
                fd, tmp_path = tempfile.mkstemp(prefix=".snapshots_", suffix=".tmp", dir=parent_dir)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, abs_path)
                tmp_path = None
            except Exception as e:
                logger.error(f"Failed to persist posture snapshots: {e}")
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

    def list_snapshots(self) -> List[DriftSnapshot]:
        """Return all captured snapshots in chronological order."""
        with self._lock:
            return list(self._snapshots)

    def get_snapshot(self, snapshot_id: str) -> Optional[DriftSnapshot]:
        """Retrieve a specific snapshot by ID."""
        with self._lock:
            for snap in self._snapshots:
                if snap.snapshot_id == snapshot_id:
                    return snap
            return None

    @staticmethod
    def build_snapshot(
        items: Sequence[Any],
        cluster_count: int = 0,
        label: Optional[str] = None,
        snapshot_id: Optional[str] = None,
        captured_at: Optional[str] = None,
    ) -> DriftSnapshot:
        """Create an in-memory DriftSnapshot from active findings without persisting it."""
        sev_counts: Dict[str, int] = {s: 0 for s in _SEVERITIES}
        prio_counts: Dict[str, int] = {p.value: 0 for p in Priority}
        risk_scores: List[float] = []
        kev_count = 0
        finding_ids: List[str] = []

        for item in items:
            extracted = _coerce_finding_fields(item)
            f = extracted["finding"]
            prio = extracted["prioritization"]
            intel = extracted["threat_intel"]

            fid = str(f.get("id") or "")
            if fid:
                finding_ids.append(fid)

            sev = str(f.get("severity") or "MEDIUM").strip().upper()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

            p_enum = _resolve_priority(extracted["suggested_priority"], prio, sev)
            prio_counts[p_enum.value] = prio_counts.get(p_enum.value, 0) + 1

            comp = prio.get("composite_risk_score")
            if comp is not None:
                risk_scores.append(float(comp))
            else:
                cvss = f.get("cvss_score")
                risk_scores.append(float(cvss) * 10.0 if cvss is not None else 50.0)

            if intel.get("cisa_kev_listed"):
                kev_count += 1

        mean_risk = round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0.0
        max_risk = round(max(risk_scores), 2) if risk_scores else 0.0

        now_iso = captured_at or datetime.now(timezone.utc).isoformat()
        sid = snapshot_id or f"SNAP-{uuid.uuid4().hex[:8].upper()}"
        return DriftSnapshot(
            snapshot_id=sid,
            label=label,
            captured_at=now_iso,
            total_findings=len(items),
            severity_counts=sev_counts,
            priority_counts=prio_counts,
            mean_composite_risk=mean_risk,
            max_composite_risk=max_risk,
            kev_count=kev_count,
            cluster_count=cluster_count,
            finding_ids=sorted(set(finding_ids)),
        )

    def capture_snapshot(
        self,
        items: Sequence[Any],
        cluster_count: int = 0,
        label: Optional[str] = None,
    ) -> DriftSnapshot:
        """Capture and persist a release posture snapshot."""
        snap = self.build_snapshot(items=items, cluster_count=cluster_count, label=label)
        with self._lock:
            self._snapshots.append(snap)
            self._save_snapshots()
        return snap

    @staticmethod
    def compute_mttr(
        signoff_records: Sequence[SignoffRecord],
        items: Sequence[Any] = (),
        reference_time: Optional[datetime] = None,
    ) -> MTTRBreakdown:
        """
        Compute MTTR across approved/dispatched sign-off items grouped by Priority,
        plus average open aging hours for unresolved items.
        """
        now_dt = reference_time or datetime.now(timezone.utc)
        finding_lookup: Dict[str, Dict[str, Any]] = {}
        for item in items:
            extracted = _coerce_finding_fields(item)
            fid = str(extracted["finding"].get("id") or "")
            if fid:
                finding_lookup[fid] = extracted

        resolved_hours: List[float] = []
        hours_by_priority: Dict[str, List[float]] = {p.value: [] for p in Priority}
        open_aging: List[float] = []

        for rec in signoff_records:
            matched = finding_lookup.get(rec.item_id, {})
            f_dict = matched.get("finding", {})
            prio_dict = matched.get("prioritization", {}) or rec.context_metadata or {}
            suggested = matched.get("suggested_priority") or (rec.context_metadata or {}).get("suggested_priority")
            p_enum = _resolve_priority(suggested, prio_dict, rec.severity)

            start_dt = _parse_iso(f_dict.get("timestamp")) or _parse_iso(rec.created_at)
            if not start_dt:
                continue

            if rec.current_state in (ReviewState.APPROVED, ReviewState.DISPATCHED):
                end_dt = None
                if rec.current_state == ReviewState.DISPATCHED and rec.dispatch_receipts:
                    end_dt = _parse_iso(rec.dispatch_receipts[-1].dispatched_at)
                end_dt = end_dt or _parse_iso(rec.updated_at) or now_dt
                delta_hrs = max(0.0, (end_dt - start_dt).total_seconds() / 3600.0)
                resolved_hours.append(delta_hrs)
                hours_by_priority[p_enum.value].append(delta_hrs)
            elif rec.current_state in (ReviewState.DRAFT, ReviewState.PENDING_REVIEW):
                age_hrs = max(0.0, (now_dt - start_dt).total_seconds() / 3600.0)
                open_aging.append(age_hrs)

        overall_mttr = round(sum(resolved_hours) / len(resolved_hours), 2) if resolved_hours else None
        by_prio_avg: Dict[str, Optional[float]] = {
            pval: (round(sum(vals) / len(vals), 2) if vals else None)
            for pval, vals in hours_by_priority.items()
        }
        open_avg = round(sum(open_aging) / len(open_aging), 2) if open_aging else None

        return MTTRBreakdown(
            overall_mttr_hours=overall_mttr,
            by_priority=by_prio_avg,
            resolved_or_dispatched_count=len(resolved_hours),
            open_aging_hours_avg=open_avg,
        )

    @classmethod
    def compare_snapshots(
        cls,
        baseline: DriftSnapshot,
        current: DriftSnapshot,
        signoff_records: Sequence[SignoffRecord] = (),
        items: Sequence[Any] = (),
        fp_predictions: Sequence[FalsePositivePrediction] = (),
        hours_per_suppressed_alert: float = 0.5,
    ) -> PostureDriftReport:
        """Compute deterministic posture deltas, MTTR, and noise-suppression savings."""
        base_set = set(baseline.finding_ids)
        curr_set = set(current.finding_ids)

        newly_introduced = sorted(curr_set - base_set)
        resolved = sorted(base_set - curr_set)
        recurring = sorted(base_set & curr_set)

        net_delta = current.total_findings - baseline.total_findings
        mean_risk_delta = round(current.mean_composite_risk - baseline.mean_composite_risk, 2)

        all_sevs = sorted(set(baseline.severity_counts.keys()) | set(current.severity_counts.keys()))
        severity_deltas = {
            sev: current.severity_counts.get(sev, 0) - baseline.severity_counts.get(sev, 0)
            for sev in all_sevs
        }

        mttr = cls.compute_mttr(signoff_records=signoff_records, items=items)

        # Quantify noise suppression from cluster deduplication + high-confidence FP flags
        dedup_suppressed = (
            max(0, current.total_findings - current.cluster_count)
            if current.cluster_count > 0 and current.total_findings > 0
            else 0
        )
        fp_flagged_count = sum(
            1 for p in fp_predictions if p.predicted_label == "LIKELY_FALSE_POSITIVE"
        )
        total_suppressed = min(current.total_findings, dedup_suppressed + fp_flagged_count)
        noise_rate = (
            round((total_suppressed / current.total_findings) * 100.0, 2)
            if current.total_findings > 0
            else 0.0
        )
        hours_saved = round(total_suppressed * hours_per_suppressed_alert, 2)

        if mean_risk_delta <= -2.0 or (net_delta < 0 and mean_risk_delta <= 0.0):
            direction = "IMPROVING"
        elif mean_risk_delta >= 2.0 or (net_delta > 0 and mean_risk_delta >= 0.0):
            direction = "DEGRADING"
        else:
            direction = "STABLE"

        summary = (
            f"Posture is {direction}: {len(resolved)} finding(s) resolved, "
            f"{len(newly_introduced)} newly introduced (net delta {net_delta:+d}), "
            f"mean composite risk delta {mean_risk_delta:+.2f}. "
            f"Noise suppression {noise_rate:.1f}% (~{hours_saved:.1f} analyst hours saved)."
        )

        return PostureDriftReport(
            baseline_snapshot_id=baseline.snapshot_id,
            current_snapshot_id=current.snapshot_id,
            baseline_captured_at=baseline.captured_at,
            current_captured_at=current.captured_at,
            total_baseline=baseline.total_findings,
            total_current=current.total_findings,
            newly_introduced_ids=newly_introduced,
            resolved_ids=resolved,
            recurring_ids=recurring,
            net_finding_delta=net_delta,
            mean_risk_delta=mean_risk_delta,
            severity_deltas=severity_deltas,
            mttr=mttr,
            noise_suppression_rate=noise_rate,
            estimated_analyst_hours_saved=hours_saved,
            drift_direction=direction,
            executive_summary=summary,
        )

    def analyze_drift(
        self,
        current_items: Sequence[Any],
        cluster_count: int = 0,
        signoff_records: Sequence[SignoffRecord] = (),
        fp_predictions: Sequence[FalsePositivePrediction] = (),
        baseline_id: Optional[str] = None,
        current_id: Optional[str] = None,
    ) -> PostureDriftReport:
        """
        Compute PostureDriftReport comparing selected snapshots, or comparing the latest
        persisted baseline snapshot against the current live inventory.
        """
        with self._lock:
            snapshots = list(self._snapshots)

        if baseline_id:
            baseline = self.get_snapshot(baseline_id)
            if not baseline:
                raise KeyError(f"Baseline snapshot '{baseline_id}' not found.")
        elif snapshots:
            baseline = snapshots[-2] if (current_id is None and len(snapshots) >= 2) else snapshots[-1]
        else:
            baseline = self.build_snapshot(
                items=current_items,
                cluster_count=cluster_count,
                label="initial-baseline",
                snapshot_id="SNAP-BASELINE",
            )

        if current_id:
            current = self.get_snapshot(current_id)
            if not current:
                raise KeyError(f"Current snapshot '{current_id}' not found.")
        else:
            current = self.build_snapshot(
                items=current_items,
                cluster_count=cluster_count,
                label="live-session",
                snapshot_id="SNAP-LIVE",
            )

        return self.compare_snapshots(
            baseline=baseline,
            current=current,
            signoff_records=signoff_records,
            items=current_items,
            fp_predictions=fp_predictions,
        )
