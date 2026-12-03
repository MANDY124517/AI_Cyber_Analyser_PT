"""
Next-Check Advisory Pipeline Orchestrator.

Coordinates deterministic rule matching, AI advisory tailoring, and batch report compilation.
"""

from __future__ import annotations
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from ai_advisory.next_check.models import (
    FindingNextCheckPlan,
    BatchNextCheckReport
)
from ai_advisory.next_check.rule_engine import (
    NextCheckRuleEngine,
    NextCheckRule
)
from ai_advisory.next_check.advisor import NextCheckAdvisor


class NextCheckPipeline:
    """End-to-end orchestrator for next-check security verification planning."""

    def __init__(
        self,
        provider: Optional[str] = None,
        rule_engine: Optional[NextCheckRuleEngine] = None,
        advisor: Optional[NextCheckAdvisor] = None
    ) -> None:
        """Initialize rule engine and advisory tailor instances."""
        self.rule_engine = rule_engine or NextCheckRuleEngine()
        self.advisor = advisor or NextCheckAdvisor(provider=provider)

    def get_catalog_rules(self) -> List[NextCheckRule]:
        """Return the complete baseline security verification rule catalog."""
        return self.rule_engine.get_all_rules()

    async def plan_for_finding(self, finding: Any) -> FindingNextCheckPlan:
        """Generate tailored verification plan for a single finding."""
        matched = self.rule_engine.match_rules_for_finding(finding)
        return await self.advisor.generate_plan(finding, matched)

    def plan_for_finding_sync(self, finding: Any) -> FindingNextCheckPlan:
        """Synchronous version for offline/CLI pipelines."""
        matched = self.rule_engine.match_rules_for_finding(finding)
        return self.advisor.generate_plan_sync(finding, matched)

    async def plan_batch(self, findings: List[Any]) -> BatchNextCheckReport:
        """Generate global verification playbook across multiple findings."""
        plans: List[FindingNextCheckPlan] = []
        for f in findings:
            p = await self.plan_for_finding(f)
            plans.append(p)

        return self._compile_batch_report(plans)

    def plan_batch_sync(self, findings: List[Any]) -> BatchNextCheckReport:
        """Synchronous batch planning for offline/CLI pipelines."""
        plans: List[FindingNextCheckPlan] = []
        for f in findings:
            p = self.plan_for_finding_sync(f)
            plans.append(p)

        return self._compile_batch_report(plans)

    def _compile_batch_report(self, plans: List[FindingNextCheckPlan]) -> BatchNextCheckReport:
        """Aggregate safety-tier counts across individual finding plans into a BatchNextCheckReport."""
        tot_checks = sum(p.total_checks for p in plans)
        safe_cnt = sum(p.safe_checks_count for p in plans)
        low_cnt = sum(p.low_impact_count for p in plans)
        intrusive_cnt = sum(p.intrusive_checks_count for p in plans)

        return BatchNextCheckReport(
            total_findings_evaluated=len(plans),
            total_checks_generated=tot_checks,
            safe_read_only_count=safe_cnt,
            low_impact_count=low_cnt,
            intrusive_count=intrusive_cnt,
            plans=plans,
            generated_at=datetime.now(timezone.utc).isoformat()
        )

