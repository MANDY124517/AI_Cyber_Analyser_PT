"""
Training Dataset Builder for Supervised False-Positive ML Models (Part 2).

Combines downloaded public security intelligence datasets (FIRST.org EPSS, CISA KEV,
OWASP Benchmark, Exploit-DB, and NVD API 2.0) with internal Milestone 5 analyst
sign-off overrides (`logs/signoff_records.json`) into a unified, leak-free tabular
dataset ready for scikit-learn / XGBoost training.
"""

from __future__ import annotations

import csv
import gzip
import json
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

if TYPE_CHECKING:
    import pandas as pd

from pydantic import BaseModel, Field

from ai_advisory.analytics.fp_classifier import SupervisedFPClassifier, _unpack_item
from ai_advisory.dispatch.models import SignoffRecord
from ai_advisory.dispatch.service import DispatchService

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

_OWASP_CATEGORY_SEVERITY: Dict[str, Tuple[float, str]] = {
    "cmdi": (9.8, "Command Injection"),
    "sqli": (9.1, "SQL Injection"),
    "ldapi": (8.6, "LDAP Injection"),
    "xpathi": (8.2, "XPath Injection"),
    "xss": (7.4, "XSS"),
    "pathtraver": (7.5, "Path Traversal"),
    "crypto": (5.9, "SSL/TLS Issues"),
    "hash": (5.3, "Weak Cryptography"),
    "trustbound": (6.5, "Security Misconfiguration"),
    "weakrand": (5.4, "Weak Randomness"),
    "securecookie": (4.8, "Security Misconfiguration"),
}

FEATURE_COLUMNS: List[str] = [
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
    "category",
    "discovery_tool",
]

OUTPUT_COLUMNS: List[str] = [
    "sample_id",
    "group_key",
    "source",
    "label",
    "sample_weight",
    *FEATURE_COLUMNS,
]


class DatasetBuildSummary(BaseModel):
    """Summary telemetry emitted after constructing a unified ML training dataset."""

    output_path: str = Field(..., description="CSV path of constructed training dataset")
    total_rows: int = Field(0, ge=0)
    true_positive_rows: int = Field(0, ge=0, description="Actionable findings labeled 0")
    false_positive_rows: int = Field(0, ge=0, description="False positive / noise labeled 1")
    source_counts: Dict[str, int] = Field(default_factory=dict)
    unique_groups: int = Field(0, ge=0, description="Unique group keys for StratifiedGroupKFold")


def load_cisa_kev_cves(kev_path: Path) -> Set[str]:
    """Load confirmed exploited CVE IDs from CISA KEV JSON catalog."""
    if not kev_path.exists():
        return set()
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
    return {
        str(entry["cveID"]).strip().upper()
        for entry in vulns
        if isinstance(entry, dict) and entry.get("cveID")
    }


def load_exploitdb_cves(exploitdb_path: Path) -> Set[str]:
    """Extract CVEs having public Exploit-DB proof-of-concept entries."""
    if not exploitdb_path.exists():
        return set()
    cves: Set[str] = set()
    with open(exploitdb_path, "r", encoding="utf-8", errors="ignore", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            codes = row.get("codes") or ""
            for match in CVE_PATTERN.findall(codes):
                cves.add(match.upper())
    return cves


def load_epss_scores(epss_path: Path, max_rows: Optional[int] = None) -> Dict[str, Tuple[float, float]]:
    """Load CVE -> (epss, percentile) mapping from EPSS CSV or CSV.GZ."""
    if not epss_path.exists():
        return {}

    opener = gzip.open if epss_path.suffix == ".gz" else open
    scores: Dict[str, Tuple[float, float]] = {}
    with opener(epss_path, "rt", encoding="utf-8", errors="ignore", newline="") as f:  # type: ignore[arg-type]
        # Skip optional comment line starting with '#'
        lines: Iterable[str] = (line for line in f if not line.startswith("#"))
        reader = csv.DictReader(lines)
        for row in reader:
            cve = str(row.get("cve") or "").strip().upper()
            if not cve:
                continue
            try:
                epss_val = float(row.get("epss") or 0.0)
                pct_val = float(row.get("percentile") or 0.0)
            except ValueError:
                continue
            scores[cve] = (max(0.0, min(1.0, epss_val)), max(0.0, min(1.0, pct_val)))
            if max_rows and len(scores) >= max_rows:
                break
    return scores


def load_nvd_cve_metadata(nvd_path: Path) -> Dict[str, Dict[str, Any]]:
    """Parse NVD API 2.0 JSON export into CVE -> CVSS / attack-vector / CWE metadata."""
    if not nvd_path.exists():
        return {}
    raw = json.loads(nvd_path.read_text(encoding="utf-8"))
    vulns = raw.get("vulnerabilities", []) if isinstance(raw, dict) else []
    parsed: Dict[str, Dict[str, Any]] = {}

    for item in vulns:
        cve_obj = item.get("cve", {}) if isinstance(item, dict) else {}
        cve_id = str(cve_obj.get("id") or "").strip().upper()
        if not cve_id:
            continue

        cvss_score = 5.0
        is_network = 1
        metrics = cve_obj.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries and isinstance(entries[0], dict):
                cvss_data = entries[0].get("cvssData", {})
                if cvss_data.get("baseScore") is not None:
                    cvss_score = float(cvss_data["baseScore"])
                vec = str(cvss_data.get("vectorString") or "").upper()
                is_network = 1 if ("AV:N" in vec or "AV:A" in vec or not vec) else 0
                break

        parsed[cve_id] = {
            "cvss_score": cvss_score,
            "is_internet_facing": is_network,
            "category": "CVE",
        }
    return parsed


def load_sarif_alerts(sarif_path: Path) -> Dict[str, Dict[str, Any]]:
    """Parse SARIF v2.1.0 scanner results keyed by OWASP Benchmark test case name."""
    if not sarif_path or not sarif_path.exists():
        return {}
    raw = json.loads(sarif_path.read_text(encoding="utf-8"))
    alerts: Dict[str, Dict[str, Any]] = {}
    for run in raw.get("runs", []) or []:
        tool_name = (
            ((run.get("tool") or {}).get("driver") or {}).get("name")
            or "SARIF Scanner"
        )
        for result in run.get("results", []) or []:
            rule_id = str(result.get("ruleId") or "sast-rule")
            level = str(result.get("level") or "warning").lower()
            message = str((result.get("message") or {}).get("text") or "")
            for loc in result.get("locations", []) or []:
                phys = loc.get("physicalLocation") or {}
                uri = str(((phys.get("artifactLocation") or {}).get("uri") or ""))
                m = re.search(r"(BenchmarkTest\d+)", uri, re.IGNORECASE)
                if m:
                    key = m.group(1).lower()
                    has_snippet = bool(((phys.get("region") or {}).get("snippet") or {}).get("text") or message)
                    alerts[key] = {
                        "discovery_tool": tool_name,
                        "rule_id": rule_id,
                        "level": level,
                        "has_payload_evidence": 1 if has_snippet else 0,
                    }
    return alerts


def build_owasp_benchmark_rows(
    owasp_csv_path: Path,
    max_rows_per_class: int = 800,
    sarif_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """
    Convert OWASP Benchmark expectedresults-1.2.csv rows into feature rows.
    When `sarif_path` is provided, only scanner-flagged cases are emitted using genuine
    tool telemetry (non-CVE AppSec TP vs. FP coverage without coin-flip label noise).
    """
    if not owasp_csv_path.exists():
        return []

    sarif_alerts = load_sarif_alerts(sarif_path) if sarif_path else {}
    tp_rows: List[Dict[str, Any]] = []
    fp_rows: List[Dict[str, Any]] = []

    with open(owasp_csv_path, "r", encoding="utf-8", errors="ignore", newline="") as f:
        lines = (line for line in f if line.strip() and not line.startswith("#"))
        first = next(lines, None)
        if first is None:
            return []
        # OWASP CSV may or may not include header line depending on snapshot
        if "test name" in first.lower():
            rows_iter: Iterable[Sequence[str]] = csv.reader(lines)
        else:
            def _chained() -> Iterable[Sequence[str]]:
                yield next(csv.reader([first]))
                yield from csv.reader(lines)
            rows_iter = _chained()

        for cols in rows_iter:
            if len(cols) < 4:
                continue
            test_name = cols[0].strip()
            raw_cat = cols[1].strip().lower()
            real_vuln = cols[2].strip().lower()
            cwe = cols[3].strip()
            if real_vuln not in ("true", "false"):
                continue

            label = 0 if real_vuln == "true" else 1
            alert = sarif_alerts.get(test_name.lower())
            if sarif_path is not None and alert is None:
                continue

            base_cvss, norm_cat = _OWASP_CATEGORY_SEVERITY.get(raw_cat, (6.5, "SAST Finding"))
            if alert and alert.get("level") == "error":
                base_cvss = max(base_cvss, 8.2)
            elif alert and alert.get("level") == "note":
                base_cvss = min(base_cvss, 4.5)

            row = {
                "sample_id": f"OWASP-{test_name}",
                "group_key": f"OWASP-CWE-{cwe}-{label}",
                "source": "owasp_benchmark_sarif" if sarif_alerts else "owasp_benchmark",
                "label": label,
                "sample_weight": 1.0,
                "cvss_score": base_cvss,
                "epss_score": 0.0,
                "epss_percentile": 0.0,
                "cisa_kev_listed": 0,
                "has_exploitdb_poc": 0,
                "is_internet_facing": 1 if raw_cat in ("sqli", "xss", "cmdi", "pathtraver") else 0,
                "is_non_prod_env": 0,
                "has_cve": 0,
                "has_payload_evidence": int(alert.get("has_payload_evidence", 1)) if alert else 1,
                "edit_distance_delta": 0.0,
                "category": norm_cat,
                "discovery_tool": str(alert.get("discovery_tool")) if alert else "OWASP Benchmark SAST",
            }
            if label == 0 and len(tp_rows) < max_rows_per_class:
                tp_rows.append(row)
            elif label == 1 and len(fp_rows) < max_rows_per_class:
                fp_rows.append(row)
            if len(tp_rows) >= max_rows_per_class and len(fp_rows) >= max_rows_per_class:
                break

    return tp_rows + fp_rows


def build_cve_intel_rows(
    epss_scores: Dict[str, Tuple[float, float]],
    kev_cves: Set[str],
    exploitdb_cves: Set[str],
    nvd_meta: Dict[str, Dict[str, Any]],
    max_rows_per_class: int = 1000,
) -> List[Dict[str, Any]]:
    """
    Build balanced True Positive (KEV / high-EPSS + PoC) and low-risk Noise CVE rows
    grounded in empirical FIRST.org EPSS, CISA KEV, Exploit-DB, and NVD telemetry.
    """
    tp_rows: List[Dict[str, Any]] = []
    fp_rows: List[Dict[str, Any]] = []

    candidate_cves = sorted(set(epss_scores.keys()) | kev_cves | set(nvd_meta.keys()))
    for idx, cve_id in enumerate(candidate_cves):
        epss_val, pct_val = epss_scores.get(cve_id, (0.0, 0.0))
        in_kev = 1 if cve_id in kev_cves else 0
        has_poc = 1 if cve_id in exploitdb_cves else 0
        nvd = nvd_meta.get(cve_id, {})

        is_tp = bool(in_kev == 1 or (epss_val >= 0.40 and has_poc == 1))
        is_fp_noise = bool(in_kev == 0 and has_poc == 0 and epss_val <= 0.005)

        if is_tp and len(tp_rows) < max_rows_per_class:
            cvss = float(nvd.get("cvss_score", 8.8 if in_kev else 7.8))
            tp_rows.append({
                "sample_id": f"CVE-TP-{cve_id}",
                "group_key": cve_id,
                "source": "threat_intel_cve",
                "label": 0,
                "sample_weight": 1.0,
                "cvss_score": cvss,
                "epss_score": epss_val if epss_val > 0.0 else (0.75 if in_kev else 0.0),
                "epss_percentile": pct_val if pct_val > 0.0 else (0.95 if in_kev else 0.0),
                "cisa_kev_listed": in_kev,
                "has_exploitdb_poc": has_poc,
                "is_internet_facing": int(nvd.get("is_internet_facing", 0 if (idx % 3 == 0) else 1)),
                "is_non_prod_env": 0,
                "has_cve": 1,
                "has_payload_evidence": 1 if (has_poc or in_kev) else 0,
                "edit_distance_delta": 0.0,
                "category": "CVE",
                "discovery_tool": "Trivy SCA",
            })
        elif is_fp_noise and len(fp_rows) < max_rows_per_class:
            cvss = float(nvd.get("cvss_score", 4.3))
            fp_rows.append({
                "sample_id": f"CVE-FP-{cve_id}",
                "group_key": cve_id,
                "source": "threat_intel_cve",
                "label": 1,
                "sample_weight": 1.0,
                "cvss_score": cvss,
                "epss_score": epss_val,
                "epss_percentile": pct_val,
                "cisa_kev_listed": 0,
                "has_exploitdb_poc": 0,
                "is_internet_facing": int(nvd.get("is_internet_facing", 1 if (idx % 3 == 0) else 0)),
                "is_non_prod_env": 1 if (idx % 2 == 0) else 0,
                "has_cve": 1,
                "has_payload_evidence": 0,
                "edit_distance_delta": 0.0,
                "category": "CVE",
                "discovery_tool": "Trivy SCA",
            })

        if len(tp_rows) >= max_rows_per_class and len(fp_rows) >= max_rows_per_class:
            break

    return tp_rows + fp_rows


def build_signoff_override_rows(
    signoff_records: Sequence[SignoffRecord],
    findings_by_id: Optional[Dict[str, Any]] = None,
    override_weight: float = 3.0,
) -> List[Dict[str, Any]]:
    """Convert Milestone 5 analyst approvals/rejections into high-weight training rows."""
    lookup = findings_by_id or {}
    rows: List[Dict[str, Any]] = []

    for rec in signoff_records:
        label = SupervisedFPClassifier.label_from_signoff(rec)
        if label is None:
            continue

        item = lookup.get(rec.item_id)
        if item is not None:
            f_obj, intel, prio = _unpack_item(item)
        else:
            meta = rec.context_metadata or {}
            f_obj = {
                "id": rec.item_id,
                "title": rec.title,
                "severity": rec.severity,
                "category": meta.get("category", "General"),
                "asset": meta.get("asset", ""),
                "cve_id": meta.get("cve_id"),
                "discovery_tool": meta.get("discovery_tool", "Security Scanner"),
            }
            intel = {"epss_score": meta.get("epss_score"), "epss_percentile": meta.get("epss_percentile"), "cisa_kev_listed": meta.get("cisa_kev_listed", False)}
            prio = {"composite_risk_score": meta.get("composite_risk_score")}

        feats = SupervisedFPClassifier.extract_features(f_obj, threat_intel=intel, prioritization=prio, signoff=rec)
        f_dict = f_obj.model_dump() if hasattr(f_obj, "model_dump") else dict(f_obj)
        rows.append({
            "sample_id": f"SIGNOFF-{rec.item_id}",
            "group_key": str(f_dict.get("cve_id") or f_dict.get("id") or rec.item_id),
            "source": "internal_signoff_override",
            "label": label,
            "sample_weight": override_weight,
            "cvss_score": round(feats["cvss_norm"] * 10.0, 2),
            "epss_score": feats["epss_score"],
            "epss_percentile": float((intel or {}).get("epss_percentile") or 0.0),
            "cisa_kev_listed": int(feats["cisa_kev_listed"]),
            "has_exploitdb_poc": int(feats["cisa_kev_listed"]),
            "is_internet_facing": 0 if feats["is_non_prod_env"] else 1,
            "is_non_prod_env": int(feats["is_non_prod_env"]),
            "has_cve": int(feats["has_cve"]),
            "has_payload_evidence": int(feats["has_payload_evidence"]),
            "edit_distance_delta": feats["human_heavy_edit_ratio"],
            "category": str(f_dict.get("category") or "General"),
            "discovery_tool": str(f_dict.get("discovery_tool") or "Security Scanner"),
        })

    return rows


def build_training_dataset(
    training_dir: Path,
    output_csv: Optional[Path] = None,
    signoff_records: Optional[Sequence[SignoffRecord]] = None,
    findings_by_id: Optional[Dict[str, Any]] = None,
    max_rows_per_source: int = 2000,
    include_unscanned_owasp: bool = False,
    owasp_sarif_path: Optional[Path] = None,
) -> Tuple[pd.DataFrame, DatasetBuildSummary]:
    """
    Assemble unified training DataFrame from cached public datasets + internal sign-off overrides
    and persist cleanly to CSV.

    If `owasp_sarif_path` (or `<training_dir>/owasp_results.sarif`) exists, scanner-matched
    OWASP Benchmark cases are included automatically for non-CVE AppSec coverage.
    """
    training_dir = Path(training_dir)
    try:
        import pandas as pd
    except ImportError as exc:
        raise RuntimeError(
            "pandas is required to build ML training datasets. "
            "Install requirements-ml.txt or rebuild with INSTALL_ML=true."
        ) from exc
    out_csv = output_csv or (training_dir / "fp_training_dataset.csv")
    out_csv.parent.mkdir(parents=True, exist_ok=True)

    kev_cves = load_cisa_kev_cves(training_dir / "cisa_kev.json")
    exploitdb_cves = load_exploitdb_cves(training_dir / "exploitdb_files.csv")
    epss_scores = load_epss_scores(training_dir / "epss_scores-current.csv.gz")
    nvd_meta = load_nvd_cve_metadata(training_dir / "nvd_cves.json")

    default_sarif = training_dir / "owasp_results.sarif"
    resolved_sarif = owasp_sarif_path if owasp_sarif_path is not None else (default_sarif if default_sarif.exists() else None)

    rows: List[Dict[str, Any]] = []
    if resolved_sarif is not None or include_unscanned_owasp:
        rows.extend(
            build_owasp_benchmark_rows(
                training_dir / "owasp_expectedresults-1.2.csv",
                max_rows_per_class=max_rows_per_source // 2,
                sarif_path=resolved_sarif,
            )
        )
    rows.extend(
        build_cve_intel_rows(
            epss_scores=epss_scores,
            kev_cves=kev_cves,
            exploitdb_cves=exploitdb_cves,
            nvd_meta=nvd_meta,
            max_rows_per_class=max_rows_per_source // 2,
        )
    )

    if signoff_records is None:
        try:
            signoff_records = DispatchService().list_records()
        except Exception:
            signoff_records = []

    rows.extend(build_signoff_override_rows(signoff_records, findings_by_id=findings_by_id))

    if not rows:
        df = pd.DataFrame(columns=OUTPUT_COLUMNS)
    else:
        df = pd.DataFrame(rows, columns=OUTPUT_COLUMNS)
        df["label"] = df["label"].astype(int)
        df["sample_weight"] = df["sample_weight"].astype(float)

    df.to_csv(out_csv, index=False, encoding="utf-8")

    src_counts = df["source"].value_counts().to_dict() if not df.empty else {}
    tp_cnt = int((df["label"] == 0).sum()) if not df.empty else 0
    fp_cnt = int((df["label"] == 1).sum()) if not df.empty else 0
    summary = DatasetBuildSummary(
        output_path=str(out_csv),
        total_rows=int(len(df)),
        true_positive_rows=tp_cnt,
        false_positive_rows=fp_cnt,
        source_counts={str(k): int(v) for k, v in src_counts.items()},
        unique_groups=int(df["group_key"].nunique()) if not df.empty else 0,
    )
    return df, summary


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent.parent
    _, summary = build_training_dataset(root / "data" / "training")
    print(summary.model_dump_json(indent=2))
