from __future__ import annotations
import asyncio
from typing import List, Dict, Any, Optional

from ..models import CorrelationCluster, CorrelationReport
from .clusterer import FindingClusterer
from .narrative import CorrelationNarrator
from .similarity import _extract_field


class CorrelationPipeline:
    """
    End-to-End Orchestrator for Finding Correlation & Deduplication.
    Combines classical deterministic clustering with schema-constrained AI root-cause narratives.
    """

    def __init__(
        self,
        clusterer: Optional[FindingClusterer] = None,
        narrator: Optional[CorrelationNarrator] = None,
        max_concurrency: int = 5
    ):
        self.clusterer = clusterer or FindingClusterer(similarity_threshold=0.65)
        self.narrator = narrator or CorrelationNarrator()
        self.max_concurrency = max(1, max_concurrency)

    async def correlate_async(
        self,
        findings: List[Any],
        enrichment_map: Optional[Dict[str, Dict[str, Any]]] = None,
        generate_narratives: bool = True
    ) -> CorrelationReport:
        """Asynchronously cluster findings and attach AI root-cause narratives."""
        # 1. Deterministic Clustering
        report = self.clusterer.cluster_findings(findings, enrichment_map=enrichment_map)

        if not generate_narratives or not report.clusters:
            return report

        # 2. Build map of finding_id -> finding dict
        finding_by_id = {}
        for f in findings:
            fid = str(_extract_field(f, "id", ""))
            if fid:
                finding_by_id[fid] = f if isinstance(f, dict) else f.model_dump()

        # 3. Generate AI Narratives for each cluster concurrently (bounded concurrency)
        semaphore = asyncio.Semaphore(self.max_concurrency)

        async def _enrich_cluster(cl: CorrelationCluster):
            async with semaphore:
                members = [finding_by_id[fid] for fid in cl.finding_ids if fid in finding_by_id]
                narrative = await self.narrator.generate_narrative(cl, members)
                cl.narrative = narrative

        await asyncio.gather(*[_enrich_cluster(cl) for cl in report.clusters])
        return report

    def correlate_sync(
        self,
        findings: List[Any],
        enrichment_map: Optional[Dict[str, Dict[str, Any]]] = None,
        generate_narratives: bool = True
    ) -> CorrelationReport:
        """Synchronously cluster findings and attach expert root-cause narratives."""
        report = self.clusterer.cluster_findings(findings, enrichment_map=enrichment_map)
        if not generate_narratives or not report.clusters:
            return report

        finding_by_id = {}
        for f in findings:
            fid = str(_extract_field(f, "id", ""))
            if fid:
                finding_by_id[fid] = f if isinstance(f, dict) else f.model_dump()

        for cl in report.clusters:
            members = [finding_by_id[fid] for fid in cl.finding_ids if fid in finding_by_id]
            cl.narrative = self.narrator.generate_narrative_sync(cl, members)

        return report

