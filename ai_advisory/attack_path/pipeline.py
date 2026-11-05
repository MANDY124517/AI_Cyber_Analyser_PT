from __future__ import annotations
import logging
from typing import List, Dict, Any, Optional

from ..models import AttackPathReport, AdvisoryFindingReport
from .chain_builder import AttackChainBuilder
from .narrative import AttackPathNarrator

logger = logging.getLogger("ai_advisory.attack_path.pipeline")


class AttackPathPipeline:
    """
    Orchestrates deterministic attack path discovery, choke point calculation,
    and grounded AI breach narrative generation.
    """

    def __init__(
        self,
        findings: List[Dict[str, Any]],
        evaluated_reports: Optional[List[AdvisoryFindingReport]] = None,
        narrator: Optional[AttackPathNarrator] = None
    ):
        self.findings = findings
        self.evaluated_reports = evaluated_reports or []
        self.builder = AttackChainBuilder(findings=findings, evaluated_reports=evaluated_reports)
        self.narrator = narrator or AttackPathNarrator()
        self.findings_map = {
            f.get("id") or f.get("finding_id", ""): f for f in findings
        }

    async def run(self, generate_narratives: bool = True) -> AttackPathReport:
        """
        Execute the attack path analysis pipeline asynchronously.
        """
        # 1. Deterministic graph traversal and choke point identification
        report = self.builder.build_attack_paths()

        # 2. Enrich with AI narratives if requested
        if generate_narratives:
            for path in report.paths:
                try:
                    narrative = await self.narrator.generate_narrative(
                        path=path,
                        findings_context=self.findings_map
                    )
                    path.narrative = narrative
                except Exception as e:
                    logger.warning(f"Failed to generate narrative for {path.path_id}: {e}")
                    # Fallback to sync heuristic
                    path.narrative = self.narrator.generate_narrative_sync(path, self.findings_map)

        return report

    def run_sync(self, generate_narratives: bool = True) -> AttackPathReport:
        """
        Execute the attack path analysis pipeline synchronously (offline / CLI).
        """
        # 1. Deterministic graph traversal and choke point identification
        report = self.builder.build_attack_paths()

        # 2. Enrich with heuristic narratives
        if generate_narratives:
            for path in report.paths:
                path.narrative = self.narrator.generate_narrative_sync(
                    path=path,
                    findings_context=self.findings_map
                )

        return report

