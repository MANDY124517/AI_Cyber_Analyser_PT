from __future__ import annotations
from typing import List, Dict, Any, Union, Optional, Tuple, Set
from collections import defaultdict, Counter
from datetime import datetime, timezone

from ..models import (
    CorrelationCluster,
    CorrelationReport,
    RootCauseType,
)
from .similarity import compute_pairwise_similarity, _extract_field


SEVERITY_ORDER = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFORMATIONAL": 1,
}

SSVC_ORDER = {
    "ACT": 4,
    "ATTEND": 3,
    "TRACK_STAR": 2,
    "TRACK": 1,
}


class FindingClusterer:
    """
    Deterministic clustering and root-cause taxonomy engine.
    Ensures 100% reproducible grouping using graph connected components.
    """

    def __init__(self, similarity_threshold: float = 0.65):
        self.similarity_threshold = similarity_threshold

    def cluster_findings(
        self,
        findings: List[Any],
        enrichment_map: Optional[Dict[str, Dict[str, Any]]] = None
    ) -> CorrelationReport:
        """
        Group findings into deterministic root-cause clusters.
        `enrichment_map` can optionally provide precomputed composite_risk_score and ssvc_decision per finding ID.
        """
        if not findings:
            return CorrelationReport(
                total_raw_findings=0,
                total_clusters=0,
                noise_reduction_percentage=0.0,
                clusters=[],
                generated_at=datetime.now(timezone.utc).isoformat()
            )

        n = len(findings)
        adj: Dict[int, List[int]] = defaultdict(list)

        # 1. Compute Pairwise Similarity Adjacency Graph
        for i in range(n):
            for j in range(i + 1, n):
                sim = compute_pairwise_similarity(findings[i], findings[j])
                if sim >= self.similarity_threshold:
                    adj[i].append(j)
                    adj[j].append(i)

        # 2. Extract Connected Components via Breadth-First Search
        visited: Set[int] = set()
        components: List[List[int]] = []

        for i in range(n):
            if i not in visited:
                component: List[int] = []
                queue = [i]
                visited.add(i)
                while queue:
                    curr = queue.pop(0)
                    component.append(curr)
                    for neighbor in adj[curr]:
                        if neighbor not in visited:
                            visited.add(neighbor)
                            queue.append(neighbor)
                components.append(component)

        # 3. Build CorrelationCluster objects for each component
        raw_clusters: List[CorrelationCluster] = []
        enrichment = enrichment_map or {}

        for comp_indices in components:
            member_findings = [findings[idx] for idx in comp_indices]
            cluster = self._build_cluster(member_findings, enrichment)
            raw_clusters.append(cluster)

        # 4. Sort clusters deterministically: Highest Risk -> Most Findings -> Title
        raw_clusters.sort(
            key=lambda c: (
                c.max_composite_risk,
                c.total_findings,
                c.title
            ),
            reverse=True
        )

        # 5. Assign stable, human-readable IDs: CORR-001, CORR-002, ...
        final_clusters: List[CorrelationCluster] = []
        for idx, cl in enumerate(raw_clusters, start=1):
            cl.cluster_id = f"CORR-{idx:03d}"
            final_clusters.append(cl)

        total_raw = len(findings)
        total_clusters = len(final_clusters)
        noise_reduction = round((1.0 - (total_clusters / total_raw)) * 100.0, 1) if total_raw > 0 else 0.0

        return CorrelationReport(
            total_raw_findings=total_raw,
            total_clusters=total_clusters,
            noise_reduction_percentage=noise_reduction,
            clusters=final_clusters,
            generated_at=datetime.now(timezone.utc).isoformat()
        )

    def _build_cluster(
        self,
        members: List[Any],
        enrichment: Dict[str, Dict[str, Any]]
    ) -> CorrelationCluster:
        """Aggregate member findings into a single CorrelationCluster."""
        finding_ids: List[str] = []
        assets_set: Set[str] = set()
        cves: List[str] = []
        cwes: List[str] = []
        components: List[str] = []
        categories: List[str] = []
        titles: List[str] = []
        severities: List[str] = []
        composite_risks: List[float] = []
        ssvc_decisions: List[str] = []

        for f in members:
            fid = str(_extract_field(f, "id", "UNKNOWN"))
            finding_ids.append(fid)

            asset = _extract_field(f, "asset")
            if asset:
                assets_set.add(str(asset))

            cve = _extract_field(f, "cve_id")
            if cve and str(cve).strip().upper().startswith("CVE-"):
                cves.append(str(cve).strip().upper())

            cwe = _extract_field(f, "cwe_id")
            if cwe:
                cwes.append(str(cwe))

            comp = _extract_field(f, "component")
            if comp:
                components.append(str(comp).strip())

            cat = _extract_field(f, "category")
            if cat:
                categories.append(str(cat).strip())

            title = _extract_field(f, "title")
            if title:
                titles.append(str(title).strip())

            sev = str(_extract_field(f, "severity", "MEDIUM")).upper()
            severities.append(sev)

            # Check precomputed enrichment or fallback to CVSS/severity estimation
            f_enrich = enrichment.get(fid, {}) if isinstance(enrichment, dict) else {}
            risk_score = f_enrich.get("composite_risk_score") if isinstance(f_enrich, dict) else None
            if risk_score is None:
                cvss = _extract_field(f, "cvss_score")
                if cvss is not None:
                    try:
                        risk_score = float(cvss) * 10.0
                    except (ValueError, TypeError):
                        risk_score = 0.0
                else:
                    risk_score = 90.0 if sev == "CRITICAL" else (75.0 if sev == "HIGH" else (50.0 if sev == "MEDIUM" else 25.0))
            try:
                composite_risks.append(float(risk_score) if risk_score is not None else 0.0)
            except (ValueError, TypeError):
                composite_risks.append(0.0)

            ssvc = f_enrich.get("ssvc_decision") if isinstance(f_enrich, dict) else None
            if ssvc is None:
                ssvc = "ACT" if sev == "CRITICAL" else ("ATTEND" if sev == "HIGH" else "TRACK")
            ssvc_decisions.append(ssvc)

        # Highest severity
        max_sev = max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0)) if severities else "MEDIUM"
        max_risk = max(composite_risks) if composite_risks else 50.0
        max_ssvc = max(ssvc_decisions, key=lambda s: SSVC_ORDER.get(s, 0)) if ssvc_decisions else "TRACK"

        # Most frequent CVE, Component, CWE, Category with deterministic tie-breaking
        def _deterministic_most_common(items: List[str]) -> Optional[str]:
            if not items:
                return None
            counts = Counter(items)
            sorted_items = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))
            return sorted_items[0][0]

        primary_cve = _deterministic_most_common(cves)
        primary_component = _deterministic_most_common(components)
        primary_cwe = _deterministic_most_common(cwes)
        primary_category = _deterministic_most_common(categories) or "General Security"

        # Deterministic Root Cause Classification
        root_cause_type = self._classify_root_cause(
            members_count=len(members),
            assets_count=len(assets_set),
            primary_cve=primary_cve,
            primary_component=primary_component,
            primary_category=primary_category
        )

        # Cluster Title Generation
        title = self._generate_cluster_title(
            primary_cve=primary_cve,
            primary_component=primary_component,
            primary_category=primary_category,
            assets_count=len(assets_set),
            sample_title=titles[0] if titles else "Security Finding Cluster"
        )

        return CorrelationCluster(
            cluster_id="TEMP-000",
            title=title,
            root_cause_type=root_cause_type, # type: ignore
            cve_id=primary_cve,
            cwe_id=primary_cwe,
            affected_component=primary_component,
            finding_ids=sorted(finding_ids),
            total_findings=len(members),
            affected_assets=sorted(list(assets_set)),
            max_severity=max_sev, # type: ignore
            max_composite_risk=round(max_risk, 1),
            highest_ssvc_decision=max_ssvc, # type: ignore
            narrative=None
        )

    def _classify_root_cause(
        self,
        members_count: int,
        assets_count: int,
        primary_cve: Optional[str],
        primary_component: Optional[str],
        primary_category: str
    ) -> str:
        """Deterministic rule-based root cause taxonomy classification."""
        cat_lower = primary_category.lower()

        # 1. Shared infrastructure / cloud misconfiguration
        if any(term in cat_lower for term in ["ssl", "tls", "cipher", "cors", "storage", "s3", "bucket", "cloud"]):
            return RootCauseType.SHARED_INFRASTRUCTURE_MISCONFIG

        # 2. Common exposed daemon or service port
        if any(term in cat_lower for term in ["exposed", "redis", "database", "daemon", "service", "kubelet", "port"]):
            return RootCauseType.COMMON_EXPOSED_SERVICE

        # 3. Shared application codebase logic flaw
        if any(term in cat_lower for term in ["idor", "bola", "xss", "sqli", "injection", "traversal", "secret", "deserialization", "auth", "token"]):
            return RootCauseType.SHARED_CODEBASE_FLAW

        # 4. Shared vulnerable package / base image
        if primary_cve or "sca" in cat_lower or "cve" in cat_lower or (primary_component and any(ext in primary_component.lower() for ext in [":", ".jar", "core", "lib", "package"])):
            return RootCauseType.SHARED_VULNERABLE_PACKAGE

        return RootCauseType.SYSTEMIC_VULNERABILITY_PATTERN

    def _generate_cluster_title(
        self,
        primary_cve: Optional[str],
        primary_component: Optional[str],
        primary_category: str,
        assets_count: int,
        sample_title: str
    ) -> str:
        """Generate concise, professional title for cluster."""
        scope_suffix = f" across {assets_count} assets" if assets_count > 1 else ""

        if primary_cve and primary_component:
            return f"Widespread {primary_component} Defect ({primary_cve}){scope_suffix}"
        if primary_cve:
            return f"Fleet-Wide Exposure: {primary_cve}{scope_suffix}"
        if primary_component:
            return f"Vulnerable Shared Component: {primary_component}{scope_suffix}"
        if primary_category and primary_category != "General Security":
            return f"Systemic {primary_category} Vulnerability{scope_suffix}"
        return f"{sample_title}{scope_suffix}"
