"""Deterministic in-memory query execution engine for compiled StructuredFilterQuery ASTs."""

from __future__ import annotations
import time
from typing import List, Dict, Any, Optional, Union, Tuple

from ..models import (
    Priority,
    FilterOperator,
    FilterField,
    FilterClause,
    StructuredFilterQuery,
    NLQueryResult,
)


class DeterministicQueryExecutor:
    """
    Deterministic In-Memory Query Execution Engine.
    Evaluates compiled StructuredFilterQuery ASTs against finding records with
    100% mathematical precision and zero hallucinations.
    """

    @classmethod
    def resolve_field_value(cls, record: Dict[str, Any], field: str) -> Any:
        """Extract and normalize a field value from a raw or enriched finding dictionary."""
        # Check top-level finding key if this is an EnrichedFinding wrapper: { "finding": {...}, "threat_intel": {...} }
        finding_core = record.get("finding", record) if isinstance(record.get("finding"), dict) else record
        threat_intel = record.get("threat_intel") or finding_core.get("threat_intel") or {}
        prioritization = record.get("prioritization") or finding_core.get("prioritization") or {}
        asset_context = record.get("asset_context") or finding_core.get("asset_context") or {}
        metadata = finding_core.get("metadata") or {}

        f = field.lower()

        if f in ["finding_id", "id"]:
            return finding_core.get("id") or finding_core.get("finding_id", "")
        elif f in ["cve_id", "cve"]:
            return finding_core.get("cve_id", "")
        elif f == "title":
            return finding_core.get("title", "")
        elif f == "severity":
            return str(finding_core.get("severity", "")).upper()
        elif f == "cvss_score":
            score = finding_core.get("cvss_score")
            return float(score) if score is not None else None
        elif f == "category":
            return finding_core.get("category", "")
        elif f == "asset":
            return finding_core.get("asset", "")
        elif f == "component":
            return finding_core.get("component", "")
        elif f == "status":
            return str(finding_core.get("status", "OPEN")).upper()
        elif f == "epss_score":
            val = threat_intel.get("epss_score") if isinstance(threat_intel, dict) else getattr(threat_intel, "epss_score", None)
            if val is None:
                val = finding_core.get("epss_score")
            return float(val) if val is not None else None
        elif f == "epss_percentile":
            val = threat_intel.get("epss_percentile") if isinstance(threat_intel, dict) else getattr(threat_intel, "epss_percentile", None)
            return float(val) if val is not None else None
        elif f == "cisa_kev_listed":
            val = threat_intel.get("cisa_kev_listed") if isinstance(threat_intel, dict) else getattr(threat_intel, "cisa_kev_listed", False)
            if val is None:
                val = finding_core.get("cisa_kev_listed", False)
            return bool(val)
        elif f == "composite_risk_score":
            val = prioritization.get("composite_risk_score") if isinstance(prioritization, dict) else getattr(prioritization, "composite_risk_score", None)
            if val is None:
                val = finding_core.get("composite_risk_score")
            return float(val) if val is not None else None
        elif f == "priority_tier":
            val = prioritization.get("priority_tier") if isinstance(prioritization, dict) else getattr(prioritization, "priority_tier", None)
            return str(val) if val else None
        elif f == "ssvc_decision":
            val = prioritization.get("ssvc_decision") if isinstance(prioritization, dict) else getattr(prioritization, "ssvc_decision", None)
            return str(val).upper() if val else None
        elif f == "environment":
            env = metadata.get("environment") if isinstance(metadata, dict) else None
            if not env and isinstance(asset_context, dict):
                env = asset_context.get("environment")
            if not env:
                asset_str = str(finding_core.get("asset", "")).lower()
                if "prod" in asset_str:
                    env = "production"
                elif "stage" in asset_str or "staging" in asset_str:
                    env = "staging"
                elif "dev" in asset_str or "development" in asset_str:
                    env = "development"
                else:
                    env = "unknown"
            return str(env).lower()

        return finding_core.get(field)

    @classmethod
    def evaluate_clause(cls, record: Dict[str, Any], clause: FilterClause) -> bool:
        """Evaluate a single filter clause against a finding record."""
        actual_val = cls.resolve_field_value(record, clause.field)
        target_val = clause.value
        op = clause.operator

        if actual_val is None:
            return False

        # Boolean comparison
        if isinstance(actual_val, bool) or clause.field in ("cisa_kev_listed", "internet_facing"):
            actual_bool = bool(actual_val)
            if op in ("IN", "NOT_IN") and isinstance(target_val, (list, tuple)):
                target_bools = [
                    x if isinstance(x, bool) else (str(x).lower() in ("true", "1", "yes"))
                    for x in target_val
                ]
                if op == "IN":
                    return actual_bool in target_bools
                elif op == "NOT_IN":
                    return actual_bool not in target_bools
            elif isinstance(target_val, (bool, str)):
                target_bool = target_val if isinstance(target_val, bool) else (str(target_val).lower() in ("true", "1", "yes"))
                if op == "EQ":
                    return actual_bool == target_bool
                elif op == "NEQ":
                    return actual_bool != target_bool
            return False

        # Numerical comparison
        if op == "BETWEEN" and isinstance(target_val, (list, tuple)) and len(target_val) >= 2:
            try:
                num_actual = float(actual_val)
                return float(target_val[0]) <= num_actual <= float(target_val[1])
            except (ValueError, TypeError):
                return False

        if isinstance(actual_val, (int, float)) and isinstance(target_val, (int, float, str)):
            try:
                num_actual = float(actual_val)
                num_target = float(target_val)
                if op == "EQ":
                    return abs(num_actual - num_target) < 1e-6
                elif op == "NEQ":
                    return abs(num_actual - num_target) >= 1e-6
                elif op == "GT":
                    return num_actual > num_target
                elif op == "GTE":
                    return num_actual >= num_target
                elif op == "LT":
                    return num_actual < num_target
                elif op == "LTE":
                    return num_actual <= num_target
            except (ValueError, TypeError):
                pass

        # String matching
        str_actual = str(actual_val).strip().lower()
        if isinstance(target_val, (list, tuple)):
            target_list = [str(t).strip().lower() for t in target_val]
            if op == "IN":
                return str_actual in target_list
            elif op == "NOT_IN":
                return str_actual not in target_list
        else:
            str_target = str(target_val).strip().lower()
            if op == "EQ":
                return str_actual == str_target
            elif op == "NEQ":
                return str_actual != str_target
            elif op == "CONTAINS":
                return str_target in str_actual
            elif op == "IN":
                return str_actual in str_target

        return False

    @classmethod
    def execute(
        cls,
        query: StructuredFilterQuery,
        findings: List[Dict[str, Any]]
    ) -> NLQueryResult:
        """Execute compiled StructuredFilterQuery against finding inventory."""
        start_time = time.perf_counter()
        matched_records: List[Dict[str, Any]] = []

        for f in findings:
            if not query.clauses:
                if "unsupported query" in (query.explanation or "").lower():
                    continue
                matched_records.append(f)
                continue

            if query.logical_operator == "OR":
                matches = any(cls.evaluate_clause(f, c) for c in query.clauses)
            else:  # Default: AND
                matches = all(cls.evaluate_clause(f, c) for c in query.clauses)

            if matches:
                matched_records.append(f)

        # Sorting
        if query.sort_by:
            ssvc_ranks: Dict[str, int] = {"ACT": 4, "ATTEND": 3, "TRACK*": 2, "TRACK_STAR": 2, "TRACK": 1}
            sev_ranks: Dict[str, int] = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFORMATIONAL": 1}

            def sort_key(rec: Dict[str, Any]) -> Tuple[int, Any]:
                """Compute a comparable tuple key for deterministic sorting."""
                val = cls.resolve_field_value(rec, query.sort_by)
                if val is None:
                    return (0, 0.0 if isinstance(query.sort_by, str) and "score" in query.sort_by else "")

                if query.sort_by == "priority_tier":
                    prio_enum = Priority.from_str(val)
                    return (1, prio_enum.sort_weight)
                elif query.sort_by == "ssvc_decision":
                    norm_val = ssvc_ranks.get(str(val).upper(), 0)
                    return (1, norm_val)
                elif query.sort_by == "severity":
                    norm_val = sev_ranks.get(str(val).upper(), 0)
                    return (1, norm_val)
                elif isinstance(val, (int, float)):
                    return (1, float(val))
                return (1, str(val))

            try:
                matched_records.sort(key=sort_key, reverse=(query.sort_order == "DESC"))
            except Exception:
                pass

        # Pagination limit
        if query.limit and query.limit > 0:
            final_records = matched_records[:query.limit]
        else:
            final_records = matched_records

        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        matched_ids = [
            (r.get("id") or r.get("finding_id") or (r.get("finding", {}).get("id") if isinstance(r.get("finding"), dict) else "UNKNOWN"))
            for r in final_records
        ]

        return NLQueryResult(
            query=query.raw_query,
            compiled_filter=query,
            interpretation=query.explanation,
            total_matched=len(matched_records),
            matched_finding_ids=matched_ids,
            matched_findings=final_records,
            execution_time_ms=elapsed_ms
        )
